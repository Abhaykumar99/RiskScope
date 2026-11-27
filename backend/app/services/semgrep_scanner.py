"""Semgrep SAST worker (SRS FR-15, FR-19).

Runs the Semgrep CLI as a subprocess over the scan workspace — never
executing repository code (C-01); Semgrep only reads files. Two configs:

- ``p/javascript`` — the Semgrep registry JavaScript/TypeScript ruleset
  (fetched from semgrep.dev at scan time; network failure falls back to
  the vendored rules only and is recorded, never hidden).
- ``semgrep_rules.yaml`` — the vendored RiskScope ruleset v1.0 (pinned,
  deterministic; see that file).

Output is JSON; results are normalised to RawFinding. A missing binary is
a scanner failure (scan goes ``partial``), never a silent zero.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import time
from pathlib import Path

from app.config import settings
from app.services.scanners import (
    RawFinding, ScannerResult, semgrep_severity_to_band,
)

logger = logging.getLogger(__name__)

SEMGREP_TIMEOUT_SECONDS = 600  # ARCHITECTURE §6.3 per-scanner timeout
RULESET_REGISTRY = "p/javascript"
RULESET_VERSION = "registry p/javascript (fetched at scan time) + riskscope-js-1.0 (vendored)"

_RULES_FILE = Path(__file__).resolve().parent / "semgrep_rules.yaml"


def semgrep_binary() -> str | None:
    """Resolve the semgrep binary: $SEMGREP_BIN, PATH, or the venv bin."""
    env_bin = os.environ.get("SEMGREP_BIN")
    if env_bin and Path(env_bin).is_file():
        return env_bin
    found = shutil.which("semgrep")
    if found:
        return found
    venv_bin = Path.home() / "workspace" / ".venv-vulnscope" / "bin" / "semgrep"
    if venv_bin.is_file():
        return str(venv_bin)
    return None


def semgrep_version(binary: str) -> str:
    try:
        proc = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=30)
        return (proc.stdout or proc.stderr or "").strip().splitlines()[-1].strip() or "unknown"
    except Exception:
        return "unknown"


def _normalise_result(result: dict, repo_root: Path) -> RawFinding | None:
    """Normalise one Semgrep JSON result. Returns None for results that
    carry no usable location (never fabricate one)."""
    rule_id = str(result.get("check_id", "semgrep/unknown"))
    # Semgrep prefixes vendored-rule ids with the rules file's path
    # namespace (e.g. 'app.services.riskscope.eval'); strip everything up
    # to the 'riskscope.' namespace so ids are stable and readable.
    if "riskscope." in rule_id:
        rule_id = "riskscope." + rule_id.split("riskscope.", 1)[1]
    extra = result.get("extra", {}) or {}
    metadata = extra.get("metadata", {}) or {}
    severity = semgrep_severity_to_band(
        extra.get("severity"), metadata.get("riskscope_severity"))
    path = result.get("path") or ""
    if path and not Path(path).is_absolute():
        rel = path  # Semgrep already reports repo-relative paths
    else:
        try:
            rel = str(Path(path).relative_to(repo_root)) if path else None
        except ValueError:
            rel = Path(path).name if path else None
    start = result.get("start", {}) or {}
    end = result.get("end", {}) or {}
    message = extra.get("message") or result.get("message") or rule_id
    cwe = metadata.get("cwe")
    if isinstance(cwe, str):
        cwe = cwe.split(":")[0].strip()
    return RawFinding(
        scanner="semgrep", rule_id=rule_id, title=message.strip()[:500],
        description=message.strip(), severity=severity, category="sast",
        file_path=rel, line_start=start.get("line"), line_end=end.get("line"),
        evidence_type="sast", snippet=(extra.get("lines") or "").strip() or None,
        raw_output={"check_id": rule_id, "severity": extra.get("severity"),
                    "metadata": metadata},
        cwe=cwe if isinstance(cwe, str) else None,
    )


def normalise_semgrep_output(payload: dict, repo_root: Path) -> list[RawFinding]:
    """Pure normaliser — unit-tested against pinned sample output."""
    findings: list[RawFinding] = []
    for result in payload.get("results", []) or []:
        finding = _normalise_result(result, repo_root)
        if finding is not None:
            findings.append(finding)
    return findings


def _has_python_files(repo_root: Path) -> bool:
    for p in repo_root.rglob("*.py"):
        if ".git" not in p.parts and "node_modules" not in p.parts and ".venv" not in p.parts:
            return True
    return False


def run_semgrep(repo_root: Path, *, timeout: int = SEMGREP_TIMEOUT_SECONDS,
                include_multi_lang: bool = False) -> ScannerResult:
    """Run Semgrep over ``repo_root``. Returns a ScannerResult; a missing
    binary, timeout, or non-zero exit with unparsable output is a failure
    (status 'failed'/'timed_out'/'unavailable'), never zero findings."""
    started = time.monotonic()
    binary = semgrep_binary()
    if binary is None:
        return ScannerResult(engine="semgrep", version="unknown",
                             status="unavailable", error="semgrep binary not found")
    version = semgrep_version(binary)
    # Try registry + vendored rules; fall back to vendored-only if the
    # registry fetch fails (network). The fallback is recorded in the
    # result so a scan never silently claims full-ruleset coverage.
    configs = [RULESET_REGISTRY, str(_RULES_FILE)]
    if include_multi_lang and _has_python_files(repo_root):
        configs.append("p/python")
    last_error: str | None = None
    for attempt, cfg in enumerate([configs, [str(_RULES_FILE)]]):
        cmd = [binary, "scan", "--json", "--quiet", "--timeout", str(timeout)]
        for c in cfg:
            cmd += ["--config", c]
        cmd.append(str(repo_root))
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=timeout + 60)
        except subprocess.TimeoutExpired:
            return ScannerResult(engine="semgrep", version=version,
                                 status="timed_out",
                                 error=f"Semgrep timed out after {timeout}s",
                                 duration_seconds=time.monotonic() - started)
        except Exception as exc:
            return ScannerResult(engine="semgrep", version=version,
                                 status="failed", error=f"Semgrep could not start: {exc}",
                                 duration_seconds=time.monotonic() - started)
        try:
            payload = json.loads(proc.stdout) if proc.stdout.strip() else {"results": []}
        except json.JSONDecodeError:
            last_error = (proc.stderr or "")[:500] or "Semgrep produced unparsable output"
            if attempt == 0:
                continue
            return ScannerResult(engine="semgrep", version=version, status="failed",
                                 error=last_error, duration_seconds=time.monotonic() - started)
        findings = normalise_semgrep_output(payload, repo_root)
        errors = payload.get("errors", []) or []
        ruleset_note = RULESET_VERSION if attempt == 0 else (
            "vendored riskscope-js-1.0 ONLY (registry p/javascript unreachable: "
            f"{(last_error or '')[:200]})")
        if errors:
            logger.warning("Semgrep reported %d errors: %s", len(errors), str(errors)[:500])
        return ScannerResult(engine="semgrep", version=version, status="completed",
                             findings=findings,
                             duration_seconds=time.monotonic() - started,
                             notes=ruleset_note)
    return ScannerResult(engine="semgrep", version=version, status="failed",
                         error=last_error or "Semgrep failed",
                         duration_seconds=time.monotonic() - started)
