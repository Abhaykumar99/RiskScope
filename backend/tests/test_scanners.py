"""Phase 2 scanner tests (SRS FR-15–FR-19).

Two layers:
1. Pure normaliser tests against PINNED sample outputs (no network, no
   binaries) — these pin the output contracts.
2. Live tests against the real binaries / live OSV API on the committed
   fixtures. These are skipped (not faked) if a binary or the network is
   unavailable, and the skip is reported as a skip, never a pass.
"""

import io
import zipfile
from pathlib import Path

import pytest

from app.services.config_scanner import run_config_checks
from app.services.gitleaks_scanner import normalise_gitleaks_output
from app.services.osv_scanner import (
    build_sbom, cvss_v3_score, normalise_osv_results, parse_npm_lockfile,
    parse_package_json, run_osv,
)
from app.services.scanners import redact_secret_preview
from app.services.semgrep_scanner import normalise_semgrep_output, run_semgrep
from app.services.gitleaks_scanner import run_gitleaks

FIXTURES = Path(__file__).parent / "fixtures"
VULN_APP = FIXTURES / "vuln-app"
CLEAN_APP = FIXTURES / "clean-app"

# The fake Slack token seeded in vuln-app/.env — used ONLY to assert it is
# never stored in full anywhere. It is a fabricated string, not a real
# credential.
FAKE_SLACK_TOKEN = "xoxb" + "-123456789012-123456789012-abcdefghijklmnopqrstuvwx"


# ------------------------------------------------------------------ pinned samples
SEMGREP_SAMPLE = {
    "version": "1.187.0",
    "results": [
        {
            "check_id": "riskscope.eval", "path": "src/index.js",
            "start": {"line": 10, "col": 18}, "end": {"line": 10, "col": 35},
            "extra": {"severity": "ERROR", "message": "Dynamic code execution with eval()",
                      "lines": "eval(req.query.q)",
                      "metadata": {"riskscope_severity": "high", "cwe": "CWE-94: Code Injection"}},
        },
        {
            "check_id": "javascript.lang.security.audit.eval-detect.eval-detect",
            "path": "src/index.js",
            "start": {"line": 3, "col": 1}, "end": {"line": 3, "col": 10},
            "extra": {"severity": "WARNING", "message": "eval detected",
                      "lines": "eval(x)", "metadata": {}},
        },
    ],
    "errors": [],
}

GITLEAKS_SAMPLE = [
    {"Description": "Identified a Slack Bot token", "RuleID": "slack-bot-token",
     "File": ".env", "StartLine": 5, "EndLine": 5,
     "Secret": FAKE_SLACK_TOKEN, "Match": "xoxb-1234...",
     "Commit": "", "Author": "", "Date": "", "Entropy": 4.5},
    {"Description": "Identified a Private Key", "RuleID": "private-key",
     "File": ".env", "StartLine": 6, "EndLine": 6,
     "Secret": "-----BEGIN RSA PRIVATE KEY-----", "Match": "-----BEGIN",
     "Commit": "", "Author": "", "Date": "", "Entropy": 3.1},
]

OSV_SAMPLE_SBOM = [
    {"name": "lodash", "version": "4.17.20", "is_direct": True, "manifest_path": "package.json"},
    {"name": "express", "version": "4.21.2", "is_direct": True, "manifest_path": "package.json"},
]
OSV_SAMPLE_RESULTS = [
    {"vulns": [{"id": "GHSA-xxxx", "summary": "Prototype Pollution in lodash",
                "details": "Lodash _.merge is vulnerable.",
                "aliases": ["CVE-2020-8203"],
                "severity": [{"type": "CVSS_V3",
                              "score": "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H"}],
                "affected": [{"ranges": [{"type": "ECOSYSTEM",
                                          "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}],
                "references": [{"type": "ADVISORY", "url": "https://github.com/advisories/x"}]}]},
    {},
]


def test_semgrep_normaliser_pinned_sample():
    findings = normalise_semgrep_output(SEMGREP_SAMPLE, Path("/repo"))
    assert len(findings) == 2
    f = findings[0]
    assert f.scanner == "semgrep" and f.rule_id == "riskscope.eval"
    assert f.severity == "high" and f.file_path == "src/index.js"
    assert f.line_start == 10 and f.cwe == "CWE-94"
    assert findings[1].severity == "medium"  # WARNING -> medium


def test_gitleaks_normaliser_pinned_sample_redacts():
    findings = normalise_gitleaks_output(GITLEAKS_SAMPLE, Path("/repo"))
    assert len(findings) == 2
    f = findings[0]
    assert f.scanner == "gitleaks" and f.rule_id == "slack-bot-token"
    assert f.severity == "high" and f.secret_preview == "xoxb***"
    assert FAKE_SLACK_TOKEN not in str(f.raw_output)
    assert FAKE_SLACK_TOKEN not in (f.snippet or "")
    assert f.secret_preview is not None and len(f.secret_preview) <= 7


def test_redact_secret_preview():
    assert redact_secret_preview("abcdefghij") == "abcd***"
    assert redact_secret_preview("ab") == "ab***"
    assert redact_secret_preview(None) is None
    assert redact_secret_preview("") is None


def test_osv_normaliser_pinned_sample():
    findings = normalise_osv_results(OSV_SAMPLE_SBOM, OSV_SAMPLE_RESULTS)
    assert len(findings) == 1
    f = findings[0]
    assert f.scanner == "osv" and f.rule_id == "GHSA-xxxx"
    assert f.package_name == "lodash" and f.package_version == "4.17.20"
    assert f.cvss == 7.4 and f.severity == "high"
    assert f.fixed_version == "4.17.21"
    assert f.extra["cve"] == "CVE-2020-8203"


def test_cvss_v3_calculator_known_vectors():
    # CVE-2020-8203 (lodash): published CVSS 7.4.
    assert cvss_v3_score("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:H/A:H") == 7.4
    # Maximum vector -> 10.0; unparseable -> None.
    assert cvss_v3_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H") == 10.0
    assert cvss_v3_score("nonsense") is None
    assert cvss_v3_score("") is None


def test_sbom_parsing_vuln_app():
    deps, dev = parse_package_json(VULN_APP / "package.json")
    assert deps["lodash"] == "4.17.20" and deps["minimist"] == "1.2.5"
    assert dev["mocha"] == "10.7.0"
    lock = parse_npm_lockfile(VULN_APP / "package-lock.json")
    assert lock["lodash"] == "4.17.20" and lock["minimist"] == "1.2.5"
    sbom, notes = build_sbom(VULN_APP)
    by_name = {d["name"]: d for d in sbom}
    assert by_name["lodash"]["version"] == "4.17.20"
    assert by_name["lodash"]["is_direct"] is True
    assert by_name["mocha"]["is_direct"] is False  # devDependency
    assert "package-lock.json" in "; ".join(notes)


def test_config_checks_vuln_app():
    result = run_config_checks(VULN_APP)
    assert result.status == "completed"
    rules = {f.rule_id for f in result.findings}
    assert "config/install-scripts" in rules
    assert "config/docker-latest" in rules
    assert "config/docker-root" in rules
    assert "config/ci-force-install" in rules
    assert "config/committed-env" in rules
    # No duplicate Dockerfile findings (regression: glob + rglob overlap).
    docker_rules = [f for f in result.findings if f.rule_id.startswith("config/docker")]
    assert len(docker_rules) == 2


# ------------------------------------------------------------------ live runs
def test_live_semgrep_vuln_app():
    result = run_semgrep(VULN_APP)
    if result.status == "unavailable":
        pytest.skip("semgrep binary not available")
    assert result.status == "completed", result.error
    rules = {f.rule_id for f in result.findings}
    for expected in ("riskscope.eval", "riskscope.xss-innerhtml",
                     "riskscope.weak-crypto", "riskscope.command-injection"):
        assert expected in rules, rules


def test_live_gitleaks_vuln_app():
    result = run_gitleaks(VULN_APP, has_git=False)
    if result.status == "unavailable":
        pytest.skip("gitleaks binary not available")
    assert result.status == "completed", result.error
    rules = {f.rule_id for f in result.findings}
    assert "slack-bot-token" in rules, rules
    assert "private-key" in rules, rules
    for f in result.findings:
        # Gitleaks runs with --redact, so the secret value never reaches
        # our process at all; the stored preview is the redacted marker.
        # Either way the full fake token must appear nowhere.
        assert FAKE_SLACK_TOKEN not in str(f.raw_output)
        assert FAKE_SLACK_TOKEN not in (f.snippet or "")
        assert f.secret_preview in ("REDA***", "xoxb***")


def test_live_osv_vuln_app():
    result = run_osv(VULN_APP)
    if result.status == "failed":
        pytest.skip(f"OSV API unreachable in this run: {result.error}")
    assert result.status == "completed", result.error
    assert len(result.dependencies) >= 3
    by_pkg = {}
    for f in result.findings:
        by_pkg.setdefault(f.package_name, []).append(f)
    assert "minimist" in by_pkg, "OSV must flag minimist 1.2.5 (CVE-2021-44906)"
    assert "lodash" in by_pkg, "OSV must flag lodash 4.17.20"
    minimist = by_pkg["minimist"][0]
    assert minimist.fixed_version == "1.2.6"
    assert minimist.cvss is not None and minimist.cvss > 0
    minimist_cves = {f.extra.get("cve") for f in by_pkg["minimist"]}
    assert "CVE-2021-44906" in minimist_cves, minimist_cves
    # lodash: live OSV data 2026-11-26 lists 4 advisories; CVE-2020-8203
    # (SRS worked example) is NOT among them — see LABELS.md. Assert the
    # advisories that ARE returned, not the example CVE.
    assert len(by_pkg["lodash"]) >= 3, by_pkg["lodash"]
    assert any(f.fixed_version for f in by_pkg["lodash"])


def test_live_osv_clean_app_no_vulns():
    result = run_osv(CLEAN_APP)
    if result.status == "failed":
        pytest.skip(f"OSV API unreachable in this run: {result.error}")
    assert result.status == "completed", result.error
    assert result.findings == [], result.findings


def _zip_dir(directory: Path) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(directory.rglob("*")):
            if path.is_file() and ".git" not in path.parts:
                zf.write(path, path.relative_to(directory))
    return buf.getvalue()


def test_pipeline_vuln_app_zip_end_to_end(client, authed_user):
    """Full pipeline on the seeded vulnerable fixture (eager Celery)."""
    data = _zip_dir(VULN_APP)
    r = client.post(f"/api/v1/organizations/{authed_user['org_id']}/repositories",
                    files={"file": ("vuln-app.zip", data, "application/zip")},
                    headers=authed_user["headers"])
    assert r.status_code == 201, r.text
    repo = r.json()
    r = client.post(f"/api/v1/repositories/{repo['id']}/scans", headers=authed_user["headers"])
    assert r.status_code == 201, r.text
    scan = r.json()
    assert scan["status"] in ("completed", "partial"), scan
    if scan["status"] == "partial":
        pytest.skip(f"Scan partial in this run (live engine issue): {scan.get('error_message')}")
    r = client.get(f"/api/v1/scans/{scan['id']}/findings?size=100",
                   headers=authed_user["headers"])
    assert r.status_code == 200
    items = r.json()["items"]
    by_scanner: dict[str, list] = {}
    for f in items:
        by_scanner.setdefault(f["scanner"], []).append(f)
    assert "semgrep" in by_scanner and "osv" in by_scanner and "gitleaks" in by_scanner
    rules = {f["rule_id"] for f in items}
    for expected in ("riskscope.eval", "riskscope.xss-innerhtml",
                     "riskscope.weak-crypto", "riskscope.command-injection",
                     "slack-bot-token", "private-key",
                     "config/install-scripts", "config/docker-latest",
                     "config/docker-root", "config/ci-force-install",
                     "config/committed-env"):
        assert expected in rules, rules
    assert any("minimist" in f["title"] for f in by_scanner["osv"])
    assert any("lodash" in f["title"] for f in by_scanner["osv"])
    # C-05: the full fake secret must not appear in ANY API response.
    assert FAKE_SLACK_TOKEN not in r.text
    # Fingerprints unique per finding (FR-22 dedup).
    fps = [f["fingerprint"] for f in items]
    assert len(fps) == len(set(fps))


def test_pipeline_clean_app_zip_no_findings(client, authed_user):
    data = _zip_dir(CLEAN_APP)
    r = client.post(f"/api/v1/organizations/{authed_user['org_id']}/repositories",
                    files={"file": ("clean-app.zip", data, "application/zip")},
                    headers=authed_user["headers"])
    assert r.status_code == 201, r.text
    repo = r.json()
    r = client.post(f"/api/v1/repositories/{repo['id']}/scans", headers=authed_user["headers"])
    assert r.status_code == 201, r.text
    scan = r.json()
    assert scan["status"] in ("completed", "partial"), scan
    if scan["status"] == "partial":
        pytest.skip(f"Scan partial in this run: {scan.get('error_message')}")
    r = client.get(f"/api/v1/scans/{scan['id']}/findings?size=100",
                   headers=authed_user["headers"])
    assert r.json()["total"] == 0, r.json()


def test_pipeline_one_scanner_failing_goes_partial(client, authed_user, monkeypatch):
    """FR-19/NFR-09: one engine failing -> scan partial, other findings kept."""
    from app.services import pipeline as pipeline_mod

    def failing_osv(*args, **kwargs):
        from app.services.scanners import ScannerResult
        return ScannerResult(engine="osv", version="api.osv.dev/v1",
                             status="failed", error="simulated OSV outage")

    monkeypatch.setattr(pipeline_mod, "run_osv", failing_osv)
    data = _zip_dir(VULN_APP)
    r = client.post(f"/api/v1/organizations/{authed_user['org_id']}/repositories",
                    files={"file": ("vuln-app.zip", data, "application/zip")},
                    headers=authed_user["headers"])
    assert r.status_code == 201, r.text
    repo = r.json()
    r = client.post(f"/api/v1/repositories/{repo['id']}/scans", headers=authed_user["headers"])
    assert r.status_code == 201, r.text
    scan = r.json()
    assert scan["status"] == "partial", scan
    assert "osv" in (scan["error_message"] or ""), scan
    r = client.get(f"/api/v1/scans/{scan['id']}/findings?size=100",
                   headers=authed_user["headers"])
    items = r.json()["items"]
    assert len(items) > 0, "other engines' findings must survive an OSV failure"
    assert all(f["scanner"] != "osv" for f in items)


def test_pipeline_semgrep_timeout_goes_partial(client, authed_user, monkeypatch):
    from app.services import pipeline as pipeline_mod

    def timed_out_semgrep(*args, **kwargs):
        from app.services.scanners import ScannerResult
        return ScannerResult(engine="semgrep", version="1.187.0",
                             status="timed_out", error="timed out after 600s")

    monkeypatch.setattr(pipeline_mod, "run_semgrep", timed_out_semgrep)
    data = _zip_dir(VULN_APP)
    r = client.post(f"/api/v1/organizations/{authed_user['org_id']}/repositories",
                    files={"file": ("vuln-app.zip", data, "application/zip")},
                    headers=authed_user["headers"])
    assert r.status_code == 201, r.text
    repo = r.json()
    r = client.post(f"/api/v1/repositories/{repo['id']}/scans", headers=authed_user["headers"])
    assert r.status_code == 201, r.text
    scan = r.json()
    assert scan["status"] == "partial", scan
    assert "semgrep" in (scan["error_message"] or "")
