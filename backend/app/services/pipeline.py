"""Full scan pipeline (Phase 2; SRS FR-15–FR-20, FR-47).

ingest -> semgrep -> gitleaks -> osv -> config -> (Phase 3: correlate +
score) -> persist -> cleanup.

Rules that bind this module:
- Never execute repository code (C-01): scanners only READ files.
- One scanner failing never loses the others' findings and never reports
  a silent zero: the scan ends ``partial`` with the failed engines named
  in ``error_message`` (FR-19, NFR-09).
- Workspaces are deleted after the scan, even on failure (C-07).
- Per-scanner timeouts are 600 s each (ARCHITECTURE §6.3); the whole
  scan budget is SCAN_TIMEOUT_SECONDS (1800 s, SRS FR-20).
"""

from __future__ import annotations

import logging
import shutil
import uuid
from pathlib import Path

from sqlalchemy.orm import Session

from app.config import settings
from app.models.repos import Repository, Scan
from app.security import utcnow
from app.services.archive import (
    NO_PACKAGE_JSON_MESSAGE,
    ArchiveValidationError,
    resolve_package_subdir,
    safe_extract_zip,
    sha256_file,
    validate_zip_archive,
)
from app.services.audit import log_audit
from app.services.config_scanner import run_config_checks
from app.services.gitleaks_scanner import run_gitleaks
from app.services.ingest import IngestError, clone_repo, workspace_dir
from app.services.osv_scanner import run_osv
from app.services.scanners import (
    ScannerResult, persist_dependencies, persist_findings,
)
from app.services.semgrep_scanner import run_semgrep

logger = logging.getLogger(__name__)


def _prepare_workspace(scan: Scan, repo: Repository, db: Session) -> tuple[Path, bool, str | None, bool]:
    """Clone/extract into the scan workspace and locate package.json if present.

    Returns (code_root, has_git, effective_subdir, has_package_json).
    Raises IngestError / ArchiveValidationError.
    """
    ws = workspace_dir(scan.id)
    ws.mkdir(parents=True, exist_ok=True)
    code_root = ws / "repo"
    has_git = False
    if repo.source_type == "git_url":
        if not repo.url:
            raise IngestError("Repository has no URL")
        scan.commit_sha = clone_repo(repo.url, code_root)
        scan.source_filename = None
        has_git = True
    elif repo.source_type == "upload":
        if not repo.upload_path or not Path(repo.upload_path).is_file():
            raise IngestError("Uploaded archive is missing")
        upload = Path(repo.upload_path)
        scan.archive_checksum = sha256_file(upload)
        scan.source_filename = repo.upload_filename
        validate_zip_archive(upload)
        safe_extract_zip(upload, code_root)
    else:
        raise IngestError(f"Unknown source type: {repo.source_type}")
    pkg_path, effective_subdir = resolve_package_subdir(code_root, repo.package_subdir)
    if pkg_path is None and settings.REQUIRE_PACKAGE_JSON:
        raise IngestError(NO_PACKAGE_JSON_MESSAGE)
    return code_root, has_git, effective_subdir, (pkg_path is not None)


def run_scan_pipeline(scan_id: uuid.UUID, db: Session) -> Scan:
    """Run the whole pipeline for one scan. Always cleans the workspace."""
    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if scan is None:
        raise IngestError(f"Scan {scan_id} not found")
    repo = db.query(Repository).filter(Repository.id == scan.repository_id).first()
    if repo is None:
        raise IngestError(f"Repository for scan {scan_id} not found")

    scan.status = "running"
    scan.started_at = utcnow()
    db.commit()
    log_audit(db, action="scan.started", entity_type="scan", entity_id=scan.id,
              user_id=scan.triggered_by, organization_id=repo.organization_id)
    db.commit()

    ws = workspace_dir(scan.id)
    versions: dict[str, str] = {"ingest": "1.0.0"}
    failed_engines: list[str] = []
    notes: list[str] = []
    total_findings = 0
    try:
        code_root, has_git, effective_subdir, has_package_json = _prepare_workspace(scan, repo, db)
        db.commit()

        results: list[ScannerResult] = []
        for runner in (
            lambda: run_semgrep(code_root, include_multi_lang=(not has_package_json)),
            lambda: run_gitleaks(code_root, has_git=has_git),
            lambda: run_osv(code_root, package_subdir=effective_subdir),
            lambda: run_config_checks(code_root, package_subdir=effective_subdir),
        ):
            try:
                results.append(runner())
            except Exception as exc:  # a scanner must never crash the pipeline
                logger.exception("Scanner runner raised")
                results.append(ScannerResult(engine="unknown", version="unknown",
                                             status="failed", error=str(exc)[:500]))

        for res in results:
            versions[res.engine] = res.version
            if res.notes:
                notes.append(f"{res.engine}: {res.notes}")
            if res.status != "completed":
                failed_engines.append(f"{res.engine} ({res.status}"
                                      f"{': ' + res.error if res.error else ''})")
            if res.dependencies:
                persist_dependencies(db, scan_id=scan.id, repository_id=repo.id,
                                     dependencies=res.dependencies)
            if res.findings:
                created = persist_findings(
                    db, scan_id=scan.id, repository_id=repo.id,
                    organization_id=repo.organization_id, findings=res.findings)
                total_findings += len(created)
        db.commit()

        # Phase 3 hook: correlation + reachability + scoring. Absent in
        # Phase 2 (modules do not exist yet) — the pipeline still completes
        # and the findings are stored unranked (risk_scores empty).
        try:
            from app.services.correlation import analyse_reachability, correlate_scan
            from app.services.scoring import score_scan

            correlate_scan(db, scan)
            analyse_reachability(db, scan, code_root, package_subdir=effective_subdir)
            score_scan(db, scan)
            db.commit()
        except ImportError:
            logger.info("Phase 3 modules not present; scan stored without correlation/scoring")

        if failed_engines:
            scan.status = "partial"
            scan.error_message = ("Scan partial — failed engines: " + "; ".join(failed_engines)
                                  + f". {total_findings} findings stored from the engines that ran.")
        else:
            scan.status = "completed"
            scan.error_message = None
        scan.finished_at = utcnow()
        scan.scanner_versions = versions
        repo.status = "ready"
        repo.last_scan_at = utcnow()
        db.commit()
        log_audit(db, action="scan.completed", entity_type="scan", entity_id=scan.id,
                  user_id=scan.triggered_by, organization_id=repo.organization_id,
                  details={"status": scan.status, "findings": total_findings,
                           "failed_engines": failed_engines,
                           "scanner_versions": versions})
        db.commit()
        return scan
    except (IngestError, ArchiveValidationError) as exc:
        scan.status = "failed"
        scan.error_message = str(exc)[:1000]
        scan.finished_at = utcnow()
        scan.scanner_versions = versions
        repo.status = "error"
        db.commit()
        log_audit(db, action="scan.failed", entity_type="scan", entity_id=scan.id,
                  user_id=scan.triggered_by, organization_id=repo.organization_id,
                  details={"error": str(exc)[:500]})
        db.commit()
        return scan
    finally:
        shutil.rmtree(ws, ignore_errors=True)
        if repo.source_type == "upload" and repo.upload_path:
            try:
                Path(repo.upload_path).unlink(missing_ok=True)
            except OSError:
                pass
            repo.upload_path = None
            db.commit()
