"""Gitleaks secret-detection worker (SRS FR-17, FR-19).

Runs the Gitleaks binary as a subprocess over the scan workspace. For Git
sources the full history is scanned (default); for ZIP uploads there is no
``.git`` directory, so ``--no-git`` scans the extracted tree only.

Secret handling (SRS C-05, binding): the binary is run with ``--redact``
and the normaliser additionally truncates every secret preview to its
first 4 characters. The full secret value is NEVER stored — not in the
database, not in logs, not in evidence ``raw_output``.

Exit-code note: Gitleaks exits 1 when it finds leaks. Exit 1 with a
parseable JSON report is a SUCCESS with findings, not a failure.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import tempfile
import time
from pathlib import Path

from app.services.scanners import (
    RawFinding, ScannerResult, redact_secret_preview,
)

logger = logging.getLogger(__name__)

GITLEAKS_TIMEOUT_SECONDS = 600  # ARCHITECTURE §6.3 per-scanner timeout

# Gitleaks rules that are usually low-value noise in a demo/teaching
# context are kept (they are real findings); only the generic rule is
# downgraded — see normalise_gitleaks_output.
_GENERIC_RULES = {"generic-api-key"}


def gitleaks_binary() -> str | None:
    """Resolve the gitleaks binary: $GITLEAKS_BIN, backend/tools/, PATH."""
    env_bin = os.environ.get("GITLEAKS_BIN")
    if env_bin and Path(env_bin).is_file():
        return env_bin
    bundled = Path(__file__).resolve().parent.parent.parent / "tools" / "gitleaks"
    if bundled.is_file():
        return str(bundled)
    return shutil.which("gitleaks")


def gitleaks_version(binary: str) -> str:
    try:
        proc = subprocess.run([binary, "version"], capture_output=True, text=True, timeout=30)
        return (proc.stdout or proc.stderr or "").strip().splitlines()[0].strip() or "unknown"
    except Exception:
        return "unknown"


def normalise_gitleaks_output(payload: list, repo_root: Path) -> list[RawFinding]:
    """Pure normaliser — unit-tested against pinned sample output.

    ``payload`` is the parsed JSON report (a list). Every secret value is
    dropped at this point: only a 4-character preview survives.
    """
    findings: list[RawFinding] = []
    for item in payload or []:
        if not isinstance(item, dict):
            continue
        rule_id = str(item.get("RuleID") or "gitleaks/unknown")
        file_path = str(item.get("File") or "")
        if file_path and not Path(file_path).is_absolute():
            rel = file_path  # Gitleaks already reports repo-relative paths
        else:
            try:
                rel = str(Path(file_path).relative_to(repo_root)) if file_path else None
            except ValueError:
                rel = Path(file_path).name if file_path else None
        secret = item.get("Secret")
        preview = redact_secret_preview(str(secret) if secret else None)
        description = str(item.get("Description") or f"Secret detected ({rule_id})")
        severity = "medium" if rule_id in _GENERIC_RULES else "high"
        findings.append(RawFinding(
            scanner="gitleaks", rule_id=rule_id,
            title=f"{description} in {rel or 'repository'}",
            description=description, severity=severity, category="secret",
            file_path=rel, line_start=item.get("StartLine"),
            line_end=item.get("EndLine"), evidence_type="secret",
            snippet=(str(item.get("Match") or "")[:200] or None),
            raw_output={"rule_id": rule_id, "description": description,
                        "commit": item.get("Commit"), "author": item.get("Author"),
                        "date": item.get("Date"), "entropy": item.get("Entropy"),
                        "secret_preview": preview},
            secret_type=rule_id, secret_preview=preview,
        ))
    return findings


def run_gitleaks(repo_root: Path, *, has_git: bool,
                 timeout: int = GITLEAKS_TIMEOUT_SECONDS) -> ScannerResult:
    """Run Gitleaks over ``repo_root``. ``has_git`` selects history vs
    tree-only scanning."""
    started = time.monotonic()
    binary = gitleaks_binary()
    if binary is None:
        return ScannerResult(engine="gitleaks", version="unknown",
                             status="unavailable", error="gitleaks binary not found")
    version = gitleaks_version(binary)
    with tempfile.TemporaryDirectory(prefix="riskscope-gitleaks-") as tmp:
        report = Path(tmp) / "report.json"
        cmd = [binary, "detect", "--source", str(repo_root),
               "--report-format", "json", "--report-path", str(report),
               "--no-banner", "--redact"]
        if not has_git:
            cmd.append("--no-git")
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return ScannerResult(engine="gitleaks", version=version,
                                 status="timed_out",
                                 error=f"Gitleaks timed out after {timeout}s",
                                 duration_seconds=time.monotonic() - started)
        except Exception as exc:
            return ScannerResult(engine="gitleaks", version=version,
                                 status="failed", error=f"Gitleaks could not start: {exc}",
                                 duration_seconds=time.monotonic() - started)
        # Exit 0 = no leaks; 1 = leaks found; anything else = error.
        if proc.returncode not in (0, 1):
            return ScannerResult(
                engine="gitleaks", version=version, status="failed",
                error=f"Gitleaks exited {proc.returncode}: {(proc.stderr or '')[:500]}",
                duration_seconds=time.monotonic() - started)
        try:
            payload = json.loads(report.read_text()) if report.exists() else []
        except (json.JSONDecodeError, OSError) as exc:
            return ScannerResult(engine="gitleaks", version=version, status="failed",
                                 error=f"Gitleaks report unreadable: {exc}",
                                 duration_seconds=time.monotonic() - started)
        findings = normalise_gitleaks_output(payload, repo_root)
        return ScannerResult(engine="gitleaks", version=version, status="completed",
                             findings=findings,
                             duration_seconds=time.monotonic() - started,
                             notes=f"history={'yes' if has_git else 'no (ZIP tree only)'}")
