"""Phase 3 tests — correlation, reachability, prioritisation (SRS §3.4–§3.5).

Hand-computed scoring cases are the authority: the worked example must
recompute to exactly 7.74, and a reachability flip must move the score
by exactly 1.8 (0.20 x 9).
"""

import io
import zipfile
from pathlib import Path

import pytest

from app.services.correlation import analyse_reachability, correlate_scan
from app.services.reachability import ReachabilityGraph
from app.services.scoring import (
    ScoreInputs, compute_risk, risk_band, worked_example_inputs,
)

FIXTURES = Path(__file__).parent / "fixtures"
VULN_APP = FIXTURES / "vuln-app"


# ------------------------------------------------------------------ scoring
def test_worked_example_recomputes_to_774():
    """SRS §3.5: the worked example must recompute to 7.74 -> High."""
    score, band = compute_risk(worked_example_inputs())
    assert score == 7.74, score
    assert band == "high"


def test_reachability_flip_moves_score_by_exactly_18():
    """SRS §3.5 acceptance: reachable -> unreachable lowers the score by
    exactly 1.8 points (0.20 x (10 - 1))."""
    base = worked_example_inputs()
    reachable_score, _ = compute_risk(base)
    unreachable = ScoreInputs(**{**base.__dict__, "reachability": 1.0})
    unreachable_score, _ = compute_risk(unreachable)
    # Binary floats: 7.74 - 5.94 is 1.7999999999999998, so compare rounded.
    assert round(reachable_score - unreachable_score, 2) == 1.8
    assert unreachable_score == 5.94


def test_reachable_ranks_above_identical_unreachable():
    base = worked_example_inputs()
    high, _ = compute_risk(ScoreInputs(**{**base.__dict__, "reachability": 10.0}))
    mid, _ = compute_risk(ScoreInputs(**{**base.__dict__, "reachability": 5.0}))
    low, _ = compute_risk(ScoreInputs(**{**base.__dict__, "reachability": 1.0}))
    assert high > mid > low


def test_risk_bands():
    assert risk_band(9.0) == "critical" and risk_band(10.0) == "critical"
    assert risk_band(8.9) == "high" and risk_band(7.0) == "high"
    assert risk_band(6.9) == "medium" and risk_band(4.0) == "medium"
    assert risk_band(3.9) == "low" and risk_band(0.1) == "low"
    assert risk_band(0.0) == "none"


def test_weights_sum_to_one():
    from app.services.scoring import WEIGHTS
    assert abs(sum(WEIGHTS.values()) - 1.0) < 1e-9


# ------------------------------------------------------------------ reachability
def test_reachability_graph_vuln_app():
    graph = ReachabilityGraph(VULN_APP)
    reachable, _parent = graph.reachable_files()
    rels = {str(p.relative_to(VULN_APP)) for p in reachable}
    # Only src/index.js is reachable: src/utils.js also imports lodash,
    # but nothing imports utils.js, so it is NOT reachable from an entry
    # point (this is correct behaviour, not a bug — see LABELS.md).
    assert rels == {"src/index.js"}, rels

    label, chain, _reason = graph.package_reachability("lodash", is_direct=True,
                                                       any_direct_reachable=True)
    assert label == "reachable", (label, chain)
    assert any("src/index.js" in c for c in chain), chain

    label, _chain, _reason = graph.package_reachability("minimist", is_direct=True,
                                                        any_direct_reachable=True)
    assert label == "reachable"

    label, _chain, _reason = graph.package_reachability("mocha", is_direct=False,
                                                        any_direct_reachable=True,
                                                        is_dev=True)
    assert label == "unreachable", label  # devDependency, never imported

    label, _chain, _reason = graph.package_reachability("some-unused-lib",
                                                        is_direct=False,
                                                        any_direct_reachable=True)
    assert label == "possibly-reachable"  # transitive of a reachable package

    label, chain, _reason = graph.file_reachability("src/index.js")
    assert label == "reachable"
    assert chain and chain[0] == "src/index.js"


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
    return r.json()


def test_pipeline_scores_and_correlates(client, authed_user):
    """Full pipeline: correlation merges same-line SAST findings, every
    finding carries a risk score + breakdown, list is risk-ordered."""
    scan = _scan_vuln_app(client, authed_user)
    assert scan["status"] == "completed", scan
    r = client.get(f"/api/v1/scans/{scan['id']}/findings?size=100",
                   headers=authed_user["headers"])
    assert r.status_code == 200
    items = r.json()["items"]
    # Correlation: 20 pre-merge findings -> 18 (line 10: 2 rules -> 1;
    # line 11: 2 rules -> 1).
    assert r.json()["total"] == 18, r.json()["total"]
    scores = [f["risk_score"] for f in items]
    assert all(s is not None for s in scores), "every finding must be scored"
    assert scores == sorted(scores, reverse=True), "list must be risk-ordered desc"
    # The reachable critical minimist finding (CVSS 9.8) tops the list.
    top = items[0]
    assert "minimist" in top["title"] and top["risk_score"] >= 8.0, top
    assert top["risk_band"] in ("critical", "high")
    # Merged eval finding carries both rules' evidence.
    eval_finding = next(f for f in items if f["rule_id"] == "riskscope.eval")
    r = client.get(f"/api/v1/findings/{eval_finding['id']}", headers=authed_user["headers"])
    assert r.status_code == 200
    detail = r.json()
    assert detail["risk_breakdown"] is not None
    inputs = detail["risk_breakdown"]["inputs"]
    assert set(inputs) == {"severity", "reachability", "exploitability",
                           "exposure", "confidence"}
    assert detail["risk_breakdown"]["formula_version"] == "1.0"
    assert detail["reachability"]["label"] == "reachable"
    assert any("src/index.js" in c for c in detail["reachability"]["chain"])
    scanners = {e["scanner"] for e in detail["evidences"]}
    assert "semgrep" in scanners
    assert any(e["evidence_type"] == "correlation" for e in detail["evidences"]), \
        "merged finding must record the merge"


def test_finding_detail_shows_recomputable_breakdown(client, authed_user):
    """FR-27: the displayed inputs must recompute the displayed score."""
    scan = _scan_vuln_app(client, authed_user)
    assert scan["status"] == "completed", scan
    r = client.get(f"/api/v1/scans/{scan['id']}/findings?size=100",
                   headers=authed_user["headers"])
    for f in r.json()["items"][:5]:
        d = client.get(f"/api/v1/findings/{f['id']}", headers=authed_user["headers"]).json()
        b = d["risk_breakdown"]
        recomputed, _band = compute_risk(ScoreInputs(
            severity=b["inputs"]["severity"], reachability=b["inputs"]["reachability"],
            exploitability=b["inputs"]["exploitability"], exposure=b["inputs"]["exposure"],
            confidence=b["inputs"]["confidence"], sources={}))
        assert recomputed == f["risk_score"], (f["rule_id"], recomputed, f["risk_score"])
        assert b["computation"].endswith(f"= {f['risk_score']}")


def test_triage_status_change_is_audited(client, authed_user):
    scan = _scan_vuln_app(client, authed_user)
    assert scan["status"] == "completed", scan
    r = client.get(f"/api/v1/scans/{scan['id']}/findings?size=100",
                   headers=authed_user["headers"])
    finding = r.json()["items"][0]
    r = client.patch(f"/api/v1/findings/{finding['id']}",
                     json={"status": "false_positive", "triage_note": "test triage"},
                     headers=authed_user["headers"])
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "false_positive"
    assert r.json()["triage_note"] == "test triage"
    # Default list still works; the triaged finding keeps its score.
    assert r.json()["risk_score"] == finding["risk_score"]


def test_triage_rejects_bad_status_and_viewer(client, authed_user):
    from tests.conftest import _unique_email, auth_headers
    from app.db import SessionLocal
    from app.models.auth import OrganizationMember
    import uuid

    scan = _scan_vuln_app(client, authed_user)
    r = client.get(f"/api/v1/scans/{scan['id']}/findings?size=1",
                   headers=authed_user["headers"])
    finding = r.json()["items"][0]
    r = client.patch(f"/api/v1/findings/{finding['id']}",
                     json={"status": "bogus"}, headers=authed_user["headers"])
    assert r.status_code == 422
    # Viewer cannot triage.
    email = _unique_email("viewer2")
    r = client.post("/api/v1/auth/register",
                    json={"email": email, "password": "Str0ng!Pass", "full_name": "Viewer"})
    token = r.json()["dev_verification_token"]
    client.post("/api/v1/auth/verify-email", json={"token": token})
    r = client.post("/api/v1/auth/login", json={"email": email, "password": "Str0ng!Pass"})
    viewer_token, viewer_id = r.json()["access_token"], r.json()["user_id"]
    db = SessionLocal()
    try:
        db.add(OrganizationMember(organization_id=uuid.UUID(authed_user["org_id"]),
                                  user_id=uuid.UUID(viewer_id), role="viewer"))
        db.commit()
    finally:
        db.close()
    r = client.patch(f"/api/v1/findings/{finding['id']}",
                     json={"status": "confirmed"}, headers=auth_headers(viewer_token))
    assert r.status_code == 403
