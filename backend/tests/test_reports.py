"""Phase 4 tests — dashboard + reports (SRS FR-31, FR-37, FR-38).

Reports must contain exactly the findings the API serves (same data,
same counts); the JSON report must validate and the PDF must be a real
PDF with the findings table.
"""

import io
import json
import zipfile
from pathlib import Path

import pytest

FIXTURES = Path(__file__).parent / "fixtures"
VULN_APP = FIXTURES / "vuln-app"


def _zip_dir(directory: Path) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(directory.rglob("*")):
            if path.is_file() and ".git" not in path.parts:
                zf.write(path, path.relative_to(directory))
    return buf.getvalue()


def _scan_vuln_app(client, authed_user):
    data = _zip_dir(VULN_APP)
    r = client.post(f"/api/v1/organizations/{authed_user['org_id']}/repositories",
                    files={"file": ("vuln-app.zip", data, "application/zip")},
                    headers=authed_user["headers"])
    assert r.status_code == 201, r.text
    repo = r.json()
    r = client.post(f"/api/v1/repositories/{repo['id']}/scans", headers=authed_user["headers"])
    assert r.status_code == 201, r.text
    return repo, r.json()


def test_dashboard_counts_match_api(client, authed_user):
    repo, scan = _scan_vuln_app(client, authed_user)
    assert scan["status"] == "completed", scan
    r = client.get(f"/api/v1/organizations/{authed_user['org_id']}/dashboard",
                   headers=authed_user["headers"])
    assert r.status_code == 200, r.text
    d = r.json()
    assert d["total_repositories"] >= 1 and d["total_scans"] >= 1
    assert d["total_findings"] == 18, d
    assert d["findings_by_severity"]["critical"] == 1
    assert len(d["top_10_riskiest"]) == 10
    top_scores = [f["risk_score"] for f in d["top_10_riskiest"]]
    assert top_scores == sorted(top_scores, reverse=True)
    assert d["scan_history"][0]["id"] == scan["id"]
    assert d["latest_scan_per_repository"][repo["id"]]["status"] == "completed"
    assert d["degraded"] == []


def test_json_report_matches_api_findings(client, authed_user):
    repo, scan = _scan_vuln_app(client, authed_user)
    assert scan["status"] == "completed", scan
    r = client.post(f"/api/v1/scans/{scan['id']}/reports", json={"format": "json"},
                    headers=authed_user["headers"])
    assert r.status_code == 201, r.text
    report = r.json()
    assert report["status"] == "ready"
    r = client.get(f"/api/v1/reports/{report['id']}/download",
                   headers=authed_user["headers"])
    assert r.status_code == 200
    assert "application/json" in r.headers["content-type"]
    data = json.loads(r.content.decode())
    assert data["report_schema_version"] == 1
    assert data["scan"]["id"] == scan["id"]
    assert data["scan"]["commit_sha"] is None  # ZIP upload: no commit
    assert data["summary"]["total_findings"] == 18
    assert len(data["findings"]) == 18
    # Same findings as the API serves.
    api = client.get(f"/api/v1/scans/{scan['id']}/findings?size=100",
                     headers=authed_user["headers"]).json()
    assert {f["id"] for f in data["findings"]} == {f["id"] for f in api["items"]}
    assert all("risk_breakdown" in f and f["risk_breakdown"] is not None
               for f in data["findings"])
    assert data["methodology"]["formula_version"] == "1.0"


def test_pdf_report_is_real_pdf_with_findings(client, authed_user):
    repo, scan = _scan_vuln_app(client, authed_user)
    assert scan["status"] == "completed", scan
    r = client.post(f"/api/v1/scans/{scan['id']}/reports", json={"format": "pdf"},
                    headers=authed_user["headers"])
    assert r.status_code == 201, r.text
    report = r.json()
    assert report["status"] == "ready"
    r = client.get(f"/api/v1/reports/{report['id']}/download",
                   headers=authed_user["headers"])
    assert r.status_code == 200
    assert "application/pdf" in r.headers["content-type"]
    assert r.content[:5] == b"%PDF-", r.content[:20]
    assert len(r.content) > 5000, "PDF suspiciously small"
    # The PDF is generated uncompressed (pageCompression=0), so the text
    # layer is searchable in the raw bytes.
    text = r.content.decode("latin-1", errors="ignore")
    assert "minimist" in text
    assert "RiskScope" in text
    # Report list endpoint shows the report.
    r = client.get(f"/api/v1/scans/{scan['id']}/reports", headers=authed_user["headers"])
    assert r.json()["total"] == 1


def test_report_rejects_bad_format_and_incomplete_scan(client, authed_user, monkeypatch):
    from app.routers import repositories as repos_router

    monkeypatch.setattr(repos_router.ingest_scan, "delay", lambda scan_id: None)
    data = _zip_dir(VULN_APP)
    r = client.post(f"/api/v1/organizations/{authed_user['org_id']}/repositories",
                    files={"file": ("vuln-app.zip", data, "application/zip")},
                    headers=authed_user["headers"])
    repo = r.json()
    r = client.post(f"/api/v1/repositories/{repo['id']}/scans", headers=authed_user["headers"])
    scan = r.json()
    assert scan["status"] == "queued"
    r = client.post(f"/api/v1/scans/{scan['id']}/reports", json={"format": "pdf"},
                    headers=authed_user["headers"])
    assert r.status_code == 409
    # Bad format on a completed scan is a 422.
    _repo2, scan2 = _scan_vuln_app(client, authed_user)
    r = client.post(f"/api/v1/scans/{scan2['id']}/reports", json={"format": "xml"},
                    headers=authed_user["headers"])
    assert r.status_code == 422


def test_global_scan_list_exists(client, authed_user):
    _repo, scan = _scan_vuln_app(client, authed_user)
    r = client.get("/api/v1/scans", headers=authed_user["headers"])
    assert r.status_code == 200, r.text
    assert any(s["id"] == scan["id"] for s in r.json())


def test_purge_old_reports_deletes_only_expired(client, authed_user):
    """FR-40 / C-SEC-5 (Phase 5): reports older than REPORT_RETENTION_DAYS
    (90) are deleted — file and row; fresh reports survive."""
    import uuid
    from datetime import datetime, timedelta, timezone

    from app.config import settings
    from app.db import get_session_factory
    from app.models.findings import Report
    from app.tasks import purge_old_reports

    _repo, scan = _scan_vuln_app(client, authed_user)
    old = client.post(f"/api/v1/scans/{scan['id']}/reports", json={"format": "json"},
                      headers=authed_user["headers"]).json()
    fresh = client.post(f"/api/v1/scans/{scan['id']}/reports", json={"format": "pdf"},
                        headers=authed_user["headers"]).json()
    SessionLocal, _eng = get_session_factory(settings.DATABASE_URL)
    db = SessionLocal()
    try:
        old_row = db.query(Report).filter(Report.id == uuid.UUID(old["id"])).one()
        old_path = old_row.file_path
        assert old_path and Path(old_path).exists()
        old_row.created_at = datetime.now(timezone.utc) - timedelta(days=91)
        db.commit()
        fresh_path = db.query(Report).filter(Report.id == uuid.UUID(fresh["id"])).one().file_path
    finally:
        db.close()
    result = purge_old_reports()
    assert result == {"removed": 1}, result
    assert not Path(old_path).exists()
    assert Path(fresh_path).exists()
    r = client.get(f"/api/v1/reports/{old['id']}", headers=authed_user["headers"])
    assert r.status_code == 404
    r = client.get(f"/api/v1/reports/{fresh['id']}", headers=authed_user["headers"])
    assert r.status_code == 200
