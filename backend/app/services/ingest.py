"""Ingest worker logic (FR-08–FR-14; THREAT_MODEL §5.6 C-MAL-1..4).

Phase-1 ingest only: clone/extract -> validate package.json -> record the
ingest outcome -> delete the workspace. NO scanner runs here (Phase 2);
no finding is ever fabricated.

Scan terminal state (Phase 1 decision, documented in backend/README.md):
after a successful ingest the scan is set to ``partial`` with
error_message = "Ingest complete; scanners not yet implemented (Phase 2)".
``completed`` is reserved for a scan whose scanners actually ran (FR-19:
never silently report zero findings / never report complete while an
engine is still pending). The API/UI label for this state is
"Ingest complete — awaiting scanners (Phase 2)".

Safety (C-MAL-2): git clone runs with
  GIT_CONFIG_NOSYSTEM=1, core.hooksPath=/dev/null
so no repository hook can ever execute, and no repo script/build/install
step is ever run. Repository contents are read as data only.
"""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import uuid
from pathlib import Path

from sqlalchemy.orm import Session

from app.config import settings
from app.models.repos import Repository, Scan
from app.services.archive import (
    NO_PACKAGE_JSON_MESSAGE,
    ArchiveValidationError,
    find_package_json,
    safe_extract_zip,
    sha256_file,
    validate_zip_archive,
)
from app.services.audit import log_audit
from app.services.ssrf import validate_github_repo_url
from app.security import utcnow

logger = logging.getLogger(__name__)

INGEST_PARTIAL_MESSAGE = "Ingest complete; scanners not yet implemented (Phase 2)"
SCANNER_VERSIONS_PHASE1 = {
    "ingest": "1.0.0",
    "semgrep": "pending-phase-2",
    "gitleaks": "pending-phase-2",
    "osv": "pending-phase-2",
}


class IngestError(Exception):
    pass


def workspace_dir(scan_id: uuid.UUID) -> Path:
    return settings.DATA_DIR / "workspaces" / str(scan_id)


def _dir_size_bytes(path: Path) -> int:
    total = 0
    for dirpath, _dirs, files in os.walk(path):
        for f in files:
            try:
                total += os.path.getsize(os.path.join(dirpath, f))
            except OSError:
                pass
    return total


def clone_repo(url: str, dest: Path, *, timeout: int | None = None) -> str:
    """Clone a GitHub repo (depth 1) with hooks disabled. Returns HEAD SHA.

    Raises IngestError on any failure. Never executes repo code.
    """
    validate_github_repo_url(url)  # allow-list + DNS/IP re-check (C-SSRF-1/2)
    timeout = timeout or settings.SCAN_TIMEOUT_SECONDS
    env = dict(os.environ)
    env["GIT_CONFIG_NOSYSTEM"] = "1"
    env["GIT_TERMINAL_PROMPT"] = "0"
    cmd = [
        "git",
        "-c", "core.hooksPath=/dev/null",
        "clone",
        "--depth", "1",
        url,
        str(dest),
    ]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, env=env)
    except subprocess.TimeoutExpired as exc:
        raise IngestError(f"Clone timed out after {timeout}s") from exc
    if proc.returncode != 0:
        # Do not leak stderr verbatim (it may contain URLs/tokens); keep it short.
        detail = (proc.stderr or "").strip().splitlines()
        last = detail[-1] if detail else "unknown error"
        raise IngestError(f"Clone failed: {last[:200]}")
    size = _dir_size_bytes(dest)
    if size > settings.MAX_CLONE_MB * 1024 * 1024:
        raise IngestError(f"Cloned repository exceeds the {settings.MAX_CLONE_MB} MB limit")
    try:
        head = subprocess.run(
            ["git", "-C", str(dest), "rev-parse", "HEAD"],
            capture_output=True, text=True, timeout=30, env=env,
        )
    except subprocess.TimeoutExpired as exc:
        raise IngestError("Could not read the cloned commit SHA") from exc
    if head.returncode != 0:
        raise IngestError("Could not read the cloned commit SHA")
    return head.stdout.strip()


def run_ingest(scan_id: uuid.UUID, db: Session) -> Scan:
    """Run Phase-1 ingest for a scan. Always cleans the workspace, even on failure."""
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if scan is None:
        raise IngestError(f"Scan {scan_id} not found")
    repo = db.query(Repository).filter(Repository.id == scan.repository_id).first()
    if repo is None:
        raise IngestError(f"Repository for scan {scan_id} not found")

    scan.status = "running"
    scan.started_at = utcnow()
    scan.scanner_versions = dict(SCANNER_VERSIONS_PHASE1)
    db.commit()
    log_audit(db, action="scan.started", entity_type="scan", entity_id=scan.id,
              user_id=scan.triggered_by, organization_id=repo.organization_id)
    db.commit()

    ws = workspace_dir(scan.id)
    ws.mkdir(parents=True, exist_ok=True)
    os.chmod(ws, 0o700)
    code_root = ws / "repo"
    try:
        if repo.source_type == "git_url":
            if not repo.url:
                raise IngestError("Repository has no URL")
            commit_sha = clone_repo(repo.url, code_root)
            scan.commit_sha = commit_sha
            scan.source_filename = None
        elif repo.source_type == "upload":
            if not repo.upload_path or not Path(repo.upload_path).is_file():
                raise IngestError("Uploaded archive is missing")
            upload = Path(repo.upload_path)
            scan.archive_checksum = sha256_file(upload)
            scan.source_filename = repo.upload_filename
            validate_zip_archive(upload)  # validated before extraction (C-04)
            safe_extract_zip(upload, code_root)
        else:
            raise IngestError(f"Unknown source type: {repo.source_type}")

        # FR-11: Node.js/React check — package.json at root or declared subdir.
        if find_package_json(code_root, repo.package_subdir) is None:
            raise IngestError(NO_PACKAGE_JSON_MESSAGE)

        # Ingest succeeded; scanners are Phase 2 (see module docstring).
        scan.status = "partial"
        scan.error_message = INGEST_PARTIAL_MESSAGE
        scan.finished_at = utcnow()
        repo.status = "ready"
        repo.last_scan_at = utcnow()
        db.commit()
        log_audit(db, action="scan.completed", entity_type="scan", entity_id=scan.id,
                  user_id=scan.triggered_by, organization_id=repo.organization_id,
                  details={"status": "partial", "note": INGEST_PARTIAL_MESSAGE,
                           "commit_sha": scan.commit_sha, "archive_checksum": scan.archive_checksum})
        db.commit()
        return scan
    except (IngestError, ArchiveValidationError) as exc:
        scan.status = "failed"
        scan.error_message = str(exc)[:1000]
        scan.finished_at = utcnow()
        repo.status = "error"
        db.commit()
        log_audit(db, action="scan.failed", entity_type="scan", entity_id=scan.id,
                  user_id=scan.triggered_by, organization_id=repo.organization_id,
                  details={"error": str(exc)[:500]})
        db.commit()
        return scan
    finally:
        # C-07: source files are kept only for the duration of the scan.
        shutil.rmtree(ws, ignore_errors=True)
        # Uploaded archives are deleted immediately after ingest.
        if repo.source_type == "upload" and repo.upload_path:
            try:
                Path(repo.upload_path).unlink(missing_ok=True)
            except OSError:
                pass
            repo.upload_path = None
            db.commit()
