"""Phase 6 evaluation harness (VulnScope, 2026-11-27).

Runs the full VulnScope pipeline (BL-5 / AB-3), the baseline scanners
(BL-1/BL-2/BL-4) and the ablations (AB-0..AB-3) on the three existing
fixtures (vuln-app, clean-app, node-app) and dumps SAFE finding lists
(file/line/rule-id/scanner/severity/category/risk-score/reachability
only -- never titles, descriptions, snippets, secret values or code
excerpts) to JSON under this directory.

Design (see research/RESULTS.md SS6.2):
- Full pipeline: run_scan_pipeline() driven directly (no HTTP, no
  Celery/Redis needed), 3 timed runs per repo, ZIP upload path.
- Baselines: the scanner functions themselves (run_semgrep,
  run_gitleaks, run_osv, run_config_checks) on an extracted copy of
  each fixture, 3 timed runs each. BL-4 = union, severity-ranked.
- Ablations: raw findings from one direct scanner pass persisted to a
  fresh Scan row per config; correlate_scan / analyse_reachability /
  score_scan called selectively per config. AB-0 must agree with BL-4.
- No fixture code is executed: scanners only READ files (pipeline
  C-01); no npm install, no build, no hooks.

Run from backend/ with the project venv:
    cd ~/workspace/vulnscope/backend
    ~/workspace/.venv-vulnscope/bin/python \
        ../research/eval-runs/2026-11-27/harness.py
"""

from __future__ import annotations

import json
import platform
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
import zipfile
from datetime import datetime, timezone
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[3] / "backend"
sys.path.insert(0, str(BACKEND_DIR))

OUT = Path(__file__).resolve().parent
REPOS = ["vuln-app", "clean-app", "node-app"]
FIXTURES = BACKEND_DIR / "tests" / "fixtures"
N_RUNS = 3
SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def safe_raw(rf) -> dict:
    """A RawFinding reduced to safe fields only (no text excerpts)."""
    return {
        "scanner": rf.scanner,
        "rule_id": rf.rule_id,
        "severity": rf.severity,
        "category": rf.category,
        "file_path": rf.file_path,
        "line_start": rf.line_start,
        "line_end": rf.line_end,
        "package_name": rf.package_name,
        "package_version": rf.package_version,
        "vuln_id": rf.vuln_id,
        "cvss": rf.cvss,
        "cve": (rf.extra or {}).get("cve"),
    }


def dump(obj, name: str) -> None:
    path = OUT / name
    path.write_text(json.dumps(obj, indent=2, sort_keys=True))
    print(f"wrote {path} ({len(json.dumps(obj))} bytes)")


# ------------------------------------------------------------------ zips
def make_zip(repo: str) -> Path:
    """Zip a fixture dir's contents at the archive root (same layout as
    the Phase 2 ~/workspace/vuln-app.zip). Reads files; executes nothing."""
    src = FIXTURES / repo
    dest = OUT / "zips" / f"{repo}.zip"
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in sorted(src.rglob("*")):
            if p.is_file():
                zf.write(p, p.relative_to(src))
    return dest


# ------------------------------------------------------------------ env
def env_record() -> dict:
    def _run(cmd):
        try:
            return subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=60).stdout.strip().splitlines()[-1]
        except Exception as exc:  # noqa: BLE001
            return f"unavailable: {exc}"

    rec = {
        "date_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "date_ist": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        "machine": f"{platform.system()} {platform.release()} {platform.machine()}",
        "python": sys.version.split()[0],
        "node": _run(["node", "--version"]),
        "semgrep": _run([str(Path.home() / "workspace" / ".venv-vulnscope"
                             / "bin" / "semgrep"), "--version"]),
        "gitleaks": _run([str(BACKEND_DIR / "tools" / "gitleaks"), "version"]),
    }
    return rec


# ------------------------------------------------------------------ DB
def setup_db():
    from app.db import Base, SessionLocal, engine  # noqa: PLC0415
    import app.models  # noqa: F401,PLC0415  (registers models)
    from app.models.auth import Organization, OrganizationMember, User  # noqa: PLC0415

    Base.metadata.create_all(bind=engine)
    db = SessionLocal()
    org = db.query(Organization).filter(
        Organization.slug == "eval-2026-11-27").first()
    if org is None:
        org = Organization(name="Phase 6 evaluation",
                           slug="eval-2026-11-27")
        db.add(org)
        db.commit()
        db.refresh(org)
    user = db.query(User).filter(
        User.email == "eval-2026-11-27@vulnscope.local").first()
    if user is None:
        user = User(email="eval-2026-11-27@vulnscope.local",
                    full_name="Phase 6 evaluation", email_verified=True,
                    password_hash=None)
        db.add(user)
        db.commit()
        db.refresh(user)
        db.add(OrganizationMember(organization_id=org.id, user_id=user.id,
                                  role="admin"))
        db.commit()
    return db, org, user


def dump_scan_findings(db, scan_id, name: str) -> list[dict]:
    """Findings of one scan as safe dicts, incl. risk score + reachability
    label (read from the DB rows, never from evidence text)."""
    import json as _json  # noqa: PLC0415
    from app.models.findings import Finding, Reachability, RiskScore  # noqa: PLC0415

    rows = db.query(Finding).filter(Finding.scan_id == scan_id).all()
    out = []
    for f in rows:
        rs = db.query(RiskScore).filter(RiskScore.finding_id == f.id).first()
        reach = db.query(Reachability).filter(
            Reachability.finding_id == f.id).first()
        label = None
        if reach is not None and reach.analysis_detail:
            try:
                label = _json.loads(reach.analysis_detail).get("label")
            except (ValueError, AttributeError):
                label = None
        out.append({
            "scanner": f.scanner, "rule_id": f.rule_id,
            "severity": f.severity, "category": f.category,
            "file_path": f.file_path, "line_start": f.line_start,
            "line_end": f.line_end,
            "risk_score": float(rs.final_score) if rs is not None else None,
            "risk_band": rs.risk_band if rs is not None else None,
            "reachability": label,
        })
    dump(out, name)
    return out


def rank_severity(items: list[dict]) -> list[dict]:
    """Severity-only ranking (BL-4 / AB-0): band desc, stable order."""
    return sorted(items, key=lambda d: -SEV_RANK.get(d["severity"], 0))


def rank_risk(items: list[dict]) -> list[dict]:
    """Risk-score ranking (AB-1 / AB-3 / BL-5): score desc, nulls last."""
    return sorted(items,
                  key=lambda d: (-(d["risk_score"] if d["risk_score"] is not None else -1)))


# ------------------------------------------------------------------ main
def main() -> None:
    from app.db import SessionLocal  # noqa: PLC0415
    from app.models.repos import Repository, Scan  # noqa: PLC0415
    from app.services.config_scanner import run_config_checks  # noqa: PLC0415
    from app.services.correlation import (analyse_reachability,  # noqa: PLC0415
                                          correlate_scan)
    from app.services.gitleaks_scanner import run_gitleaks  # noqa: PLC0415
    from app.services.osv_scanner import run_osv  # noqa: PLC0415
    from app.services.pipeline import run_scan_pipeline  # noqa: PLC0415
    from app.services.scanners import (persist_dependencies,  # noqa: PLC0415
                                       persist_findings)
    from app.services.scoring import score_scan  # noqa: PLC0415
    from app.services.semgrep_scanner import run_semgrep  # noqa: PLC0415

    env = env_record()
    print("ENV:", json.dumps(env, indent=2))
    dump(env, "environment.json")

    zips = {repo: make_zip(repo) for repo in REPOS}
    print("ZIPS:", {k: str(v) for k, v in zips.items()})

    db, org, user = setup_db()
    run_log: dict = {"environment": env, "repos": {}, "ablations": {},
                     "baselines": {}}

    # ---- Phase A: full pipeline (BL-5 / AB-3), 3 timed runs per repo --
    for repo_name in REPOS:
        repo_row = db.query(Repository).filter(
            Repository.organization_id == org.id,
            Repository.name == f"eval-{repo_name}").first()
        if repo_row is None:
            repo_row = Repository(organization_id=org.id,
                                  name=f"eval-{repo_name}",
                                  source_type="upload", status="pending")
            db.add(repo_row)
            db.commit()
            db.refresh(repo_row)
        entry = {"runs": []}
        for i in range(1, N_RUNS + 1):
            upload = OUT / "zips" / f"run-{repo_name}-{i}.zip"
            shutil.copyfile(zips[repo_name], upload)
            repo_row.upload_path = str(upload)
            repo_row.upload_filename = f"{repo_name}.zip"
            repo_row.status = "pending"
            scan = Scan(repository_id=repo_row.id, triggered_by=user.id,
                        status="queued", trigger_type="manual")
            db.add(scan)
            db.commit()
            db.refresh(scan)
            t0 = time.monotonic()
            run_scan_pipeline(scan.id, db)
            dt = time.monotonic() - t0
            db.refresh(scan)
            findings = dump_scan_findings(
                db, scan.id, f"full-{repo_name}-run{i}.json")
            entry["runs"].append({
                "run": i, "scan_id": str(scan.id), "status": scan.status,
                "duration_seconds": round(dt, 2),
                "scanner_versions": scan.scanner_versions,
                "error_message": scan.error_message,
                "findings": len(findings),
                "by_scanner": {s: sum(1 for f in findings if f["scanner"] == s)
                               for s in sorted({f["scanner"] for f in findings})},
                "by_severity": {s: sum(1 for f in findings if f["severity"] == s)
                                for s in sorted({f["severity"] for f in findings})},
            })
            print(f"FULL {repo_name} run{i}: {scan.status} "
                  f"{dt:.1f}s {len(findings)} findings")
        run_log["repos"][repo_name] = entry

    # ---- Phase B: baselines, direct scanner calls, 3 timed runs ------
    for repo_name in REPOS:
        b_entry: dict = {}
        for engine_name, runner in (
                ("semgrep", lambda root: run_semgrep(root)),
                ("gitleaks", lambda root: run_gitleaks(root, has_git=False)),
                ("osv", lambda root: run_osv(root)),
                ("config", lambda root: run_config_checks(root))):
            timings, counts, notes = [], [], None
            last = None
            for i in range(1, N_RUNS + 1):
                with tempfile.TemporaryDirectory(prefix="eval-baseline-") as td:
                    root = Path(td) / repo_name
                    shutil.copytree(FIXTURES / repo_name, root)
                    t0 = time.monotonic()
                    res = runner(root)
                    dt = time.monotonic() - t0
                    timings.append(round(dt, 2))
                    counts.append(len(res.findings))
                    notes = res.notes
                    if i == 1:
                        last = res
            safe = [safe_raw(rf) for rf in (last.findings if last else [])]
            dump(safe, f"baseline-{engine_name}-{repo_name}.json")
            if engine_name == "osv" and last is not None:
                sbom = [{"name": d["name"], "version": d["version"],
                         "is_direct": d["is_direct"]}
                        for d in (last.dependencies or [])]
                dump(sbom, f"sbom-{repo_name}.json")
                triples = sorted({(f["package_name"], f["package_version"],
                                   f["vuln_id"], f["cve"])
                                  for f in safe if f["vuln_id"]})
                dump([{"package": t[0], "version": t[1], "advisory": t[2],
                       "cve": t[3]} for t in triples],
                     f"osv-triples-{repo_name}.json")
            b_entry[engine_name] = {
                "durations_seconds": timings,
                "median_seconds": sorted(timings)[len(timings) // 2],
                "finding_counts": counts, "status": last.status if last else None,
                "version": last.version if last else None, "notes": notes,
            }
            print(f"BASELINE {engine_name} {repo_name}: "
                  f"{counts} findings, {timings}s")
        run_log["baselines"][repo_name] = b_entry

    # ---- Phase C: ablations AB-0..AB-3 ---------------------------------
    for repo_name in REPOS:
        with tempfile.TemporaryDirectory(prefix="eval-ablation-") as td:
            root = Path(td) / repo_name
            shutil.copytree(FIXTURES / repo_name, root)
            raw: list = []
            deps: list = []
            for runner in (lambda: run_semgrep(root),
                           lambda: run_gitleaks(root, has_git=False),
                           lambda: run_osv(root),
                           lambda: run_config_checks(root)):
                res = runner()
                raw.extend(res.findings)
                if res.dependencies:
                    deps.extend(res.dependencies)
            dump([safe_raw(rf) for rf in raw], f"raw-{repo_name}.json")
            repo_row = db.query(Repository).filter(
                Repository.organization_id == org.id,
                Repository.name == f"eval-{repo_name}").first()
            c_entry: dict = {}
            for cfg, use_corr, use_reach in (
                    ("AB-0", False, False), ("AB-1", False, True),
                    ("AB-2", True, False), ("AB-3", True, True)):
                scan = Scan(repository_id=repo_row.id, triggered_by=user.id,
                            status="queued", trigger_type="manual")
                db.add(scan)
                db.commit()
                db.refresh(scan)
                if deps:
                    persist_dependencies(db, scan_id=scan.id,
                                         repository_id=repo_row.id,
                                         dependencies=deps)
                persist_findings(db, scan_id=scan.id,
                                 repository_id=repo_row.id,
                                 organization_id=org.id, findings=list(raw))
                db.commit()
                merged = None
                if use_corr:
                    merged = correlate_scan(db, scan)
                if use_reach:
                    analyse_reachability(db, scan, root)
                    score_scan(db, scan)
                db.commit()
                findings = dump_scan_findings(
                    db, scan.id, f"ablation-{cfg}-{repo_name}.json")
                ranked = (rank_risk(findings) if use_reach
                          else rank_severity(findings))
                dump(ranked, f"ranked-{cfg}-{repo_name}.json")
                c_entry[cfg] = {"scan_id": str(scan.id),
                                "findings": len(findings),
                                "merged": merged}
                print(f"ABLATION {cfg} {repo_name}: {len(findings)} findings")
            run_log["ablations"][repo_name] = c_entry

    dump(run_log, "run-log.json")
    (OUT / "run-log.md").write_text(
        "# Phase 6 run log — 2026-11-27\n\n"
        f"Environment: {json.dumps(env)}\n\n"
        "Full pipeline (BL-5), 3 runs per repo:\n"
        + "".join(
            f"- {r}: " + "; ".join(
                f"run{x['run']} {x['status']} {x['duration_seconds']}s "
                f"{x['findings']} findings" for x in e["runs"]) + "\n"
            for r, e in run_log["repos"].items())
        + "\nBaselines (median of 3 runs):\n"
        + "".join(
            f"- {r}: " + "; ".join(
                f"{eng} {v['median_seconds']}s {v['finding_counts']}"
                for eng, v in e.items()) + "\n"
            for r, e in run_log["baselines"].items())
        + "\nAblations (finding counts):\n"
        + "".join(
            f"- {r}: " + "; ".join(
                f"{cfg} {v['findings']}" for cfg, v in e.items()) + "\n"
            for r, e in run_log["ablations"].items()))
    print("DONE")


if __name__ == "__main__":
    main()
