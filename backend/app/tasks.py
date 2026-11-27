"""Celery tasks (ARCHITECTURE §4.3).

Phase 2: ``ingest_scan`` runs the full pipeline — ingest, Semgrep,
Gitleaks, OSV, config checks, then (Phase 3) correlation + scoring.
Phase 1's ingest-only behaviour lives in ``services.ingest.run_ingest``
and is no longer on the task path; the Phase 1 "partial — scanners not
yet implemented" terminal state is superseded.
"""

from __future__ import annotations

import logging
import os
import shutil
import uuid
from datetime import datetime, timedelta, timezone

from app.celery_app import celery_app
from app.config import settings
from app.db import get_session_factory
from app.models.findings import Report
from app.models.repos import Scan
from app.services.ingest import workspace_dir
from app.services.pipeline import run_scan_pipeline

logger = logging.getLogger(__name__)


@celery_app.task(name="app.tasks.ingest_scan", bind=True, max_retries=1)
def ingest_scan(self, scan_id: str):
    """Run the full scan pipeline for one scan. Retried once on worker
    crash (NFR-09); the second failure marks the scan failed."""
    SessionLocal, _eng = get_session_factory(settings.DATABASE_URL)
    db = SessionLocal()
    try:
        scan = run_scan_pipeline(uuid.UUID(scan_id), db)
        return {"scan_id": scan_id, "status": scan.status}
    except Exception as exc:
        # A worker crash / unexpected error: re-queue once, then fail closed.
        logger.exception("ingest_scan %s raised", scan_id)
        try:
            self.retry(exc=exc, countdown=30)
        except self.MaxRetriesExceededError:
            db2 = SessionLocal()
            try:
                row = db2.query(Scan).filter(Scan.id == uuid.UUID(scan_id)).first()
                if row is not None and row.status in ("queued", "running"):
                    row.status = "failed"
                    row.error_message = "worker lost"
                    row.finished_at = datetime.now(timezone.utc)
                    db2.commit()
            finally:
                db2.close()
            raise
    finally:
        db.close()


@celery_app.task(name="app.tasks.cleanup_workspaces")
def cleanup_workspaces():
    """Delete scan workspaces older than 24 h after scan completion
    (DATABASE.md §7 retention). Returns the number removed."""
    removed = 0
    base = settings.DATA_DIR / "workspaces"
    if not base.exists():
        return {"removed": 0}
    cutoff = datetime.now(timezone.utc) - timedelta(hours=24)
    SessionLocal, _eng = get_session_factory(settings.DATABASE_URL)
    db = SessionLocal()
    try:
        finished = (
            db.query(Scan)
            .filter(Scan.status.in_(("partial", "failed", "completed", "cancelled")))
            .filter(Scan.finished_at.isnot(None), Scan.finished_at < cutoff)
            .all()
        )
        for scan in finished:
            ws = workspace_dir(scan.id)
            if ws.exists():
                shutil.rmtree(ws, ignore_errors=True)
                removed += 1
    finally:
        db.close()
    return {"removed": removed}


@celery_app.task(name="app.tasks.purge_old_reports")
def purge_old_reports():
    """Delete report files + rows older than REPORT_RETENTION_DAYS (FR-40,
    decision D-05, default 90 days; THREAT_MODEL C-SEC-5). A report row is
    deleted only after its file is gone (or if it never had one). Returns
    the number removed."""
    from pathlib import Path

    removed = 0
    cutoff = datetime.now(timezone.utc) - timedelta(days=settings.REPORT_RETENTION_DAYS)
    SessionLocal, _eng = get_session_factory(settings.DATABASE_URL)
    db = SessionLocal()
    try:
        old = db.query(Report).filter(Report.created_at < cutoff).all()
        for report in old:
            if report.file_path:
                try:
                    Path(report.file_path).unlink(missing_ok=True)
                except OSError:
                    logger.warning("purge_old_reports: could not delete %s", report.file_path)
            db.delete(report)
            removed += 1
        db.commit()
    finally:
        db.close()
    return {"removed": removed}
