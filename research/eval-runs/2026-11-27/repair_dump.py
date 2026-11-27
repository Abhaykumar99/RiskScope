"""Repair harness dumps: add OSV package/advisory fields to the
DB-derived finding dumps (full-*.json, ablation-*.json).

The harness's dump_scan_findings omitted package_name / package_version
/ vuln_id / cve for OSV findings (the Finding row does not carry them),
so metrics.py classified every OSV finding as FP. The package context
lives in the finding's Evidence raw_output ({"package": {...},
"vuln": {...}}); this script re-reads the ALREADY-RUN scans from the DB
(scan ids from run-log.json) and re-writes the dumps with those fields
added. No scan is re-run; numbers are unchanged apart from the fix.
Only IDs/versions/numbers are extracted -- never titles, descriptions,
snippets or vuln detail text.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[3] / "backend"
sys.path.insert(0, str(BACKEND_DIR))
OUT = Path(__file__).resolve().parent
SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def dump_scan(db, scan_id):
    from app.models.findings import Evidence, Finding, Reachability, RiskScore

    rows = db.query(Finding).filter(Finding.scan_id == scan_id).all()
    out = []
    for f in rows:
        rs = db.query(RiskScore).filter(RiskScore.finding_id == f.id).first()
        reach = db.query(Reachability).filter(
            Reachability.finding_id == f.id).first()
        label = None
        if reach is not None and reach.analysis_detail:
            try:
                label = json.loads(reach.analysis_detail).get("label")
            except (ValueError, AttributeError):
                label = None
        d = {
            "scanner": f.scanner, "rule_id": f.rule_id,
            "severity": f.severity, "category": f.category,
            "file_path": f.file_path, "line_start": f.line_start,
            "line_end": f.line_end,
            "risk_score": float(rs.final_score) if rs is not None else None,
            "risk_band": rs.risk_band if rs is not None else None,
            "reachability": label,
        }
        if f.scanner == "osv":
            # Package + advisory identity from the evidence raw_output.
            for ev in db.query(Evidence).filter(
                    Evidence.finding_id == f.id).all():
                raw = ev.raw_output or {}
                pkg = raw.get("package") if isinstance(raw, dict) else None
                vuln = raw.get("vuln") if isinstance(raw, dict) else None
                if isinstance(pkg, dict) and pkg.get("name"):
                    d["package_name"] = pkg.get("name")
                    d["package_version"] = pkg.get("version")
                if isinstance(vuln, dict):
                    d["vuln_id"] = vuln.get("id") or f.rule_id
                    aliases = vuln.get("aliases") or []
                    cve = next((a for a in aliases
                                if str(a).startswith("CVE-")), None)
                    d["cve"] = cve
                if "package_name" in d:
                    break
            d.setdefault("vuln_id", f.rule_id)
            d.setdefault("cve", None)
        out.append(d)
    return out


def main() -> None:
    from app.db import SessionLocal

    run_log = json.loads((OUT / "run-log.json").read_text())
    db = SessionLocal()
    fixed = 0
    for repo, entry in run_log["repos"].items():
        for run in entry["runs"]:
            findings = dump_scan(db, run["scan_id"])
            (OUT / f"full-{repo}-run{run['run']}.json").write_text(
                json.dumps(findings, indent=2, sort_keys=True))
            fixed += 1
    for repo, entry in run_log["ablations"].items():
        for cfg, info in entry.items():
            findings = dump_scan(db, info["scan_id"])
            (OUT / f"ablation-{cfg}-{repo}.json").write_text(
                json.dumps(findings, indent=2, sort_keys=True))
            # Regenerate the ranked artifact with the same ordering rule
            # the harness used (risk desc when scored, else severity).
            if any(f.get("risk_score") is not None for f in findings):
                ranked = sorted(
                    findings,
                    key=lambda d: (-(d["risk_score"]
                                     if d["risk_score"] is not None else -1)))
            else:
                ranked = sorted(findings,
                                key=lambda d: -SEV_RANK.get(d["severity"], 0))
            (OUT / f"ranked-{cfg}-{repo}.json").write_text(
                json.dumps(ranked, indent=2, sort_keys=True))
            fixed += 1
    print(f"re-dumped {fixed} scan files (full + ablation)")
    # Spot-check: OSV findings now carry package identity.
    for repo in ("vuln-app", "node-app"):
        items = json.loads((OUT / f"full-{repo}-run1.json").read_text())
        osv = [f for f in items if f["scanner"] == "osv"]
        print(repo, "osv findings:", len(osv),
              "with package:", sum(1 for f in osv if "package_name" in f),
              "with cve:", sum(1 for f in osv if f.get("cve")))


if __name__ == "__main__":
    main()
