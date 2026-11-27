"""Phase 5 tests — per-object authorisation, THREAT_MODEL C-IDOR-4.

Every object endpoint must enforce ownership on each request: user B
(a different organisation) must get 403/404 for user A's scan, finding,
report, repository, and dashboard — never the object itself. Unauthenticated
requests get 401. User A can still access their own objects (positive
control). Also covers the PDF markup-injection fix (C-PDF-1): a finding
title containing ``<b>`` / a stray ``<`` must not break PDF generation.
"""

import io
import uuid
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


def _register_user(client, prefix="user"):
    email = f"{prefix}-{uuid.uuid4().hex[:8]}@example.com"
    password = "Str0ng!Pass"
    r = client.post("/api/v1/auth/register",
                    json={"email": email, "password": password, "full_name": "Test User"})
    assert r.status_code == 201, r.text
    token = r.json()["dev_verification_token"]
    r = client.post("/api/v1/auth/verify-email", json={"token": token})
    assert r.status_code == 200, r.text
    r = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    body = r.json()
    return {
        "email": email,
        "token": body["access_token"],
        "user_id": body["user_id"],
        "org_id": body["organizations"][0]["organization_id"],
        "headers": {"Authorization": f"Bearer {body['access_token']}"},
    }


def _scan_vuln_app(client, user):
    data = _zip_dir(VULN_APP)
    r = client.post(f"/api/v1/organizations/{user['org_id']}/repositories",
                    files={"file": ("vuln-app.zip", data, "application/zip")},
                    headers=user["headers"])
    assert r.status_code == 201, r.text
    repo = r.json()
    r = client.post(f"/api/v1/repositories/{repo['id']}/scans", headers=user["headers"])
    assert r.status_code == 201, r.text
    scan = r.json()
    assert scan["status"] == "completed", scan
    return repo, scan


@pytest.fixture()
def users(client):
    a = _register_user(client, "alice")
    b = _register_user(client, "bob")
    return a, b


@pytest.fixture()
def a_scan(client, users):
    a, _b = users
    repo, scan = _scan_vuln_app(client, a)
    findings = client.get(f"/api/v1/scans/{scan['id']}/findings?size=1",
                          headers=a["headers"]).json()["items"]
    report = client.post(f"/api/v1/scans/{scan['id']}/reports", json={"format": "json"},
                         headers=a["headers"]).json()
    return {"user": a, "repo": repo, "scan": scan,
            "finding": findings[0], "report": report}


def test_other_user_cannot_read_scan_or_findings(client, users, a_scan):
    _a, b = users
    scan, finding = a_scan["scan"], a_scan["finding"]
    for url in (f"/api/v1/scans/{scan['id']}",
                f"/api/v1/scans/{scan['id']}/status",
                f"/api/v1/scans/{scan['id']}/findings",
                f"/api/v1/findings/{finding['id']}"):
        r = client.get(url, headers=b["headers"])
        assert r.status_code in (403, 404), (url, r.status_code, r.text)


def test_other_user_cannot_triage_or_delete(client, users, a_scan):
    _a, b = users
    scan, finding, repo = a_scan["scan"], a_scan["finding"], a_scan["repo"]
    r = client.patch(f"/api/v1/findings/{finding['id']}",
                     json={"status": "false_positive"}, headers=b["headers"])
    assert r.status_code in (403, 404), r.text
    r = client.post(f"/api/v1/scans/{scan['id']}/reports", json={"format": "pdf"},
                    headers=b["headers"])
    assert r.status_code in (403, 404), r.text
    r = client.delete(f"/api/v1/repositories/{repo['id']}", headers=b["headers"])
    assert r.status_code in (403, 404), r.text
    r = client.delete(f"/api/v1/scans/{scan['id']}", headers=b["headers"])
    assert r.status_code in (403, 404), r.text


def test_other_user_cannot_read_reports_or_repo_or_dashboard(client, users, a_scan):
    a, b = users
    report, repo, scan = a_scan["report"], a_scan["repo"], a_scan["scan"]
    for url in (f"/api/v1/scans/{scan['id']}/reports",
                f"/api/v1/reports/{report['id']}",
                f"/api/v1/reports/{report['id']}/download",
                f"/api/v1/repositories/{repo['id']}",
                f"/api/v1/organizations/{a['org_id']}/dashboard",
                f"/api/v1/organizations/{a['org_id']}/findings",
                f"/api/v1/organizations/{a['org_id']}/members"):
        r = client.get(url, headers=b["headers"])
        assert r.status_code in (403, 404), (url, r.status_code, r.text)
    # ... and cannot start a scan on A's repo either.
    r = client.post(f"/api/v1/repositories/{repo['id']}/scans", headers=b["headers"])
    assert r.status_code in (403, 404), r.text


def test_unauthenticated_gets_401(client, a_scan):
    scan, finding = a_scan["scan"], a_scan["finding"]
    for url in (f"/api/v1/scans/{scan['id']}",
                f"/api/v1/findings/{finding['id']}",
                f"/api/v1/organizations/{a_scan['user']['org_id']}/dashboard"):
        r = client.get(url)
        assert r.status_code == 401, (url, r.status_code, r.text)


def test_owner_can_still_access_everything(client, a_scan):
    a = a_scan["user"]
    scan, finding, report, repo = (a_scan["scan"], a_scan["finding"],
                                   a_scan["report"], a_scan["repo"])
    for url in (f"/api/v1/scans/{scan['id']}",
                f"/api/v1/scans/{scan['id']}/findings",
                f"/api/v1/findings/{finding['id']}",
                f"/api/v1/scans/{scan['id']}/reports",
                f"/api/v1/reports/{report['id']}",
                f"/api/v1/reports/{report['id']}/download",
                f"/api/v1/repositories/{repo['id']}",
                f"/api/v1/organizations/{a['org_id']}/dashboard"):
        r = client.get(url, headers=a["headers"])
        assert r.status_code == 200, (url, r.status_code, r.text)


def test_pdf_escapes_markup_in_finding_titles(client, users):
    """C-PDF-1: reportlab Paragraph parses markup, so untrusted strings
    (finding titles, file paths, repo names) must be escaped before they
    reach it. Pre-fix, an unclosed ``<b>`` in a title crashed PDF
    generation (ValueError at build time -> 500 on the report endpoint)
    and a ``<font size=99>`` tag restyled the report. Post-fix the tags
    render literally as data. The distinguishing check: an escaped tag's
    text APPEARS in the rendered output; an unescaped tag is consumed as
    markup and its text does not."""
    from app.services.reports import generate_pdf_bytes

    data = {
        "report_schema_version": 1,
        "generated_at": "2026-11-26T00:00:00Z",
        "generated_by": "tester@example.com",
        "repository": {"name": "evil<b>repo</b>", "url": "https://github.com/x/y",
                       "source_type": "github_public"},
        "scan": {"id": "s1", "status": "completed", "commit_sha": None,
                 "created_at": "2026-11-26T00:00:00Z", "finished_at": "2026-11-26T00:01:00Z"},
        "summary": {"total_findings": 1, "by_severity": {"high": 1},
                    "by_risk_band": {"high": 1}, "by_scanner": {"semgrep": 1},
                    "top_5_risks": [{"risk_score": 7.5, "risk_band": "high",
                                     "title": "unclosed <b> tag here",
                                     "file_path": "src/<x>.js"}]},
        "findings": [{"risk_score": 7.5, "risk_band": "high",
                      "title": "unclosed <b> tag here",
                      "description": "title with <font color=red size=99>huge red</font> text",
                      "severity": "high", "scanner": "semgrep", "rule_id": "riskscope.eval",
                      "status": "open", "file_path": "src/<x>.js", "line_start": 10,
                      "risk_breakdown": {"formula_version": "1.0",
                                         "computation": "7.5*0.35 + ... = 7.50",
                                         "inputs": {"severity": 7.5}, "sources": {"severity": "CVSS"}},
                      "reachability": {"label": "reachable",
                                       "reason": "imported via <main>.js",
                                       "chain": ["src/<x>.js", "src/index.js"]},
                      "evidences": []}],
        "methodology": {"engines": {"semgrep": "1.187.0"},
                        "formula_version": "1.0",
                        "formula": "0.35*S + 0.20*R + ...",
                        "note": "Note with <angle> brackets."},
    }
    # Pre-fix this raised ValueError (unclosed <b> at build time).
    pdf = generate_pdf_bytes(data)
    assert pdf[:5] == b"%PDF-"
    # Decode the PDF's text: reportlab writes non-ASCII fragments as
    # UTF-16BE hex strings (<FEFF...>) and ASCII as literal (...) strings.
    import re

    def pdf_text(raw: bytes) -> str:
        parts: list[str] = []
        for m in re.finditer(rb"<([0-9A-Fa-f\s]+)>", raw):
            try:
                blob = bytes.fromhex(m.group(1).decode())
            except ValueError:
                continue
            if blob[:2] == b"\xfe\xff":
                parts.append(blob[2:].decode("utf-16-be", "replace"))
            else:
                parts.append(blob.decode("latin-1", "replace"))
        for m in re.finditer(rb"\((?:[^()\\]|\\.)*\)", raw):
            s = m.group(0)[1:-1].decode("latin-1")
            s = s.replace("\\(", "(").replace("\\)", ")").replace("\\\\", "\\")
            parts.append(s)
        # Join with "" — fragments are continuations of one another
        # (joining with " " would split "<angle>" into "< angle >").
        return "".join(parts)

    text = pdf_text(pdf)
    # Tags survive literally as displayed data (whitespace normalised).
    squashed = " ".join(text.split())
    assert "unclosed <b> tag here" in squashed
    assert "<font color=red size=99>huge red</font>" in squashed
    assert "src/<x>.js" in squashed
    assert "imported via <main>.js" in squashed
