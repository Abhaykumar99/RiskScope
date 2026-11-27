"""Configuration analysis (SRS FR-18) — pure-Python checks, no subprocess.

Checks manifests, CI configuration, Dockerfiles, and committed config
files. Findings are stored under scanner ``'semgrep'`` with rule ids
``config/<check>`` because the findings table only permits the three
engine values (see scanners.py); the rule id makes the origin explicit.

Checks (minimum set from FR-18):
- package.json scripts using install hooks (preinstall/postinstall) or
  dangerous flags;
- unpinned / wildcard dependency versions;
- CI workflows running ``npm install`` with ``--force`` /
  ``--legacy-peer-deps``;
- Dockerfiles using ``:latest`` or ``USER root``;
- committed ``.env`` files (credentials in config).
"""

from __future__ import annotations

import json
import re
from pathlib import Path

from app.services.scanners import RawFinding, ScannerResult

_DANGEROUS_SCRIPT_FLAGS = ("--force", "--legacy-peer-deps")


def _rel(path: Path, root: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return path.name


def run_config_checks(repo_root: Path, *, package_subdir: str | None = None) -> ScannerResult:
    root = repo_root / package_subdir if package_subdir else repo_root
    findings: list[RawFinding] = []

    # --- package.json: scripts + dependency pinning ----------------------
    pkg_path = root / "package.json"
    try:
        pkg = json.loads(pkg_path.read_text())
    except (json.JSONDecodeError, OSError):
        pkg = {}
    if isinstance(pkg, dict):
        scripts = pkg.get("scripts") or {}
        for name, cmd in scripts.items():
            if not isinstance(cmd, str):
                continue
            if name in ("preinstall", "postinstall", "prepare"):
                findings.append(RawFinding(
                    scanner="semgrep", rule_id="config/install-scripts",
                    title=f"Install hook script '{name}' in package.json",
                    description=(f"package.json defines a '{name}' script ({cmd[:200]}). "
                                 "Install hooks execute code on `npm install`; a compromised "
                                 "dependency can use them to run arbitrary commands. "
                                 "RiskScope itself never runs install scripts (C-01)."),
                    severity="medium", category="config", file_path=_rel(pkg_path, repo_root),
                    evidence_type="config", snippet=f'"{name}": "{cmd[:200]}"',
                    raw_output={"script": name, "command": cmd[:500]}))
            if any(flag in cmd for flag in _DANGEROUS_SCRIPT_FLAGS):
                findings.append(RawFinding(
                    scanner="semgrep", rule_id="config/ci-force-install",
                    title=f"Script '{name}' uses a dangerous npm flag",
                    description=(f"Script '{name}' runs `{cmd[:200]}` with --force or "
                                 "--legacy-peer-deps, bypassing dependency safety checks."),
                    severity="medium", category="config", file_path=_rel(pkg_path, repo_root),
                    evidence_type="config", snippet=cmd[:200],
                    raw_output={"script": name, "command": cmd[:500]}))
        for section in ("dependencies", "devDependencies"):
            for dep, spec in (pkg.get(section) or {}).items():
                if isinstance(spec, str) and spec.strip() in ("*", "latest", "x", ">=0", ""):
                    findings.append(RawFinding(
                        scanner="semgrep", rule_id="config/unpinned-deps",
                        title=f"Unpinned dependency '{dep}' ({spec}) in {section}",
                        description=(f"'{dep}' is pinned to '{spec}' — any version, "
                                     "including a future compromised one, may be installed."),
                        severity="low", category="config", file_path=_rel(pkg_path, repo_root),
                        evidence_type="config", snippet=f'"{dep}": "{spec}"',
                        raw_output={"dependency": dep, "spec": spec, "section": section}))

    # --- CI workflows, Dockerfiles, and committed .env files (scan whole repo) ---
    workflow_dirs = [d for d in (repo_root / ".github" / "workflows", root / ".github" / "workflows") if d.is_dir()]
    seen_wfs: set[Path] = set()
    for wf_dir in workflow_dirs:
        for wf in sorted(wf_dir.glob("*.y*ml")):
            if wf.resolve() in seen_wfs:
                continue
            seen_wfs.add(wf.resolve())
            try:
                text = wf.read_text()
            except OSError:
                continue
            for flag in _DANGEROUS_SCRIPT_FLAGS:
                if flag in text and "npm install" in text:
                    findings.append(RawFinding(
                        scanner="semgrep", rule_id="config/ci-force-install",
                        title=f"CI workflow uses 'npm install {flag}'",
                        description=(f"{_rel(wf, repo_root)} runs `npm install` with {flag}, "
                                     "bypassing dependency safety checks in CI."),
                        severity="medium", category="config", file_path=_rel(wf, repo_root),
                        evidence_type="config", snippet=f"npm install {flag}",
                        raw_output={"workflow": _rel(wf, repo_root), "flag": flag}))
                    break

    # --- Dockerfiles --------------------------------------------------------
    dockerfiles = {
        p.resolve(): p
        for p in list(repo_root.glob("Dockerfile*")) + list(repo_root.rglob("Dockerfile"))
        if "node_modules" not in p.parts and ".git" not in p.parts
    }
    for dockerfile in sorted(dockerfiles.values()):
        try:
            lines = dockerfile.read_text().splitlines()
        except OSError:
            continue
        for i, line in enumerate(lines, start=1):
            stripped = line.strip()
            if re.match(r"(?i)FROM\s+\S+:latest(\s|$)", stripped):
                findings.append(RawFinding(
                    scanner="semgrep", rule_id="config/docker-latest",
                    title="Dockerfile uses a ':latest' base image",
                    description=(f"{_rel(dockerfile, repo_root)}:{i} pins no base-image "
                                 "version — builds are not reproducible and a future "
                                 "base image may introduce vulnerabilities."),
                    severity="medium", category="config",
                    file_path=_rel(dockerfile, repo_root), line_start=i, line_end=i,
                    evidence_type="config", snippet=stripped,
                    raw_output={"dockerfile": _rel(dockerfile, repo_root), "line": i}))
            if re.match(r"(?i)USER\s+root(\s|$)", stripped):
                findings.append(RawFinding(
                    scanner="semgrep", rule_id="config/docker-root",
                    title="Dockerfile runs as root",
                    description=(f"{_rel(dockerfile, repo_root)}:{i} sets USER root — "
                                 "the container runs with full privileges; use a "
                                 "dedicated non-root user."),
                    severity="medium", category="config",
                    file_path=_rel(dockerfile, repo_root), line_start=i, line_end=i,
                    evidence_type="config", snippet=stripped,
                    raw_output={"dockerfile": _rel(dockerfile, repo_root), "line": i}))

    # --- committed .env files ------------------------------------------------
    for env_file in repo_root.rglob(".env*"):
        if "node_modules" in env_file.parts or ".git" in env_file.parts:
            continue
        if env_file.is_file() and env_file.name.startswith(".env") and env_file.suffix not in (".example",):
            if ".env.example" in env_file.name or env_file.name.endswith(".example"):
                continue
            findings.append(RawFinding(
                scanner="semgrep", rule_id="config/committed-env",
                title=f"Committed environment file '{_rel(env_file, repo_root)}'",
                description=(f"{_rel(env_file, repo_root)} is committed to the repository. "
                             "Environment files commonly hold credentials; committed "
                             "copies leak them to everyone with repository access. "
                             "(Only the filename is reported — contents are never read.)"),
                severity="high", category="config", file_path=_rel(env_file, repo_root),
                evidence_type="config",
                raw_output={"file": _rel(env_file, repo_root)}))

    return ScannerResult(engine="config", version="riskscope-config-1.0",
                         status="completed", findings=findings)
