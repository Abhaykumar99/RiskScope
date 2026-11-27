"""Reports router — ARCHITECTURE §9.6 (FR-37, FR-38, FR-39, FR-40).

Phase 4: POST generates synchronously (FR-39 async queueing for >100
findings is NOT implemented — see services/reports.py); downloads are
audit-logged (FR-44).
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import get_current_user, get_request_ip
from app.models.auth import User
from app.models.findings import Report
from app.models.repos import Repository, Scan
from app.routers.scans import _load_scan_for_user
from app.services.audit import log_audit
from app.services.reports import create_report

router = APIRouter(tags=["reports"])


class GenerateReportBody(BaseModel):
    format: str = "pdf"


def _report_out(report: Report) -> dict:
    return {"id": str(report.id), "scan_id": str(report.scan_id),
            "format": report.format, "status": report.status,
            "error_message": report.error_message,
            "created_at": report.created_at.isoformat() if report.created_at else None}


@router.get("/scans/{scan_id}/reports")
def list_reports(scan_id: uuid.UUID, db: Session = Depends(get_db),
                 user: User = Depends(get_current_user)):
    _load_scan_for_user(scan_id, user, db)
    rows = (db.query(Report).filter(Report.scan_id == scan_id)
            .order_by(Report.created_at.desc()).all())
    return {"total": len(rows), "items": [_report_out(r) for r in rows]}


@router.post("/scans/{scan_id}/reports", status_code=status.HTTP_201_CREATED)
def generate_report(scan_id: uuid.UUID, body: GenerateReportBody,
                    request: Request, db: Session = Depends(get_db),
                    user: User = Depends(get_current_user)):
    scan = _load_scan_for_user(scan_id, user, db)
    if body.format not in ("pdf", "json"):
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                            detail="format must be 'pdf' or 'json'")
    if scan.status not in ("completed", "partial"):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT,
                            detail=f"Scan in status '{scan.status}' has no results to report yet")
    report = create_report(db, scan, user, body.format)
    log_audit(db, action="report.generated", entity_type="report", entity_id=report.id,
              user_id=user.id, organization_id=report.organization_id,
              details={"format": body.format, "status": report.status},
              ip_address=get_request_ip(request))
    db.commit()
    if report.status == "failed":
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                            detail=f"Report generation failed: {report.error_message}")
    return _report_out(report)


@router.get("/reports/{report_id}")
def get_report(report_id: uuid.UUID, db: Session = Depends(get_db),
               user: User = Depends(get_current_user)):
    report = db.query(Report).filter(Report.id == report_id).first()
    if report is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")
    # Phase 5 (C-IDOR-1): an orphaned report (scan row missing) must not be
    # served without an ownership check — treat it as not found.
    scan = db.query(Scan).filter(Scan.id == report.scan_id).first()
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")
    _load_scan_for_user(scan.id, user, db)
    return _report_out(report)


@router.get("/reports/{report_id}/download")
def download_report(report_id: uuid.UUID, request: Request,
                    db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    report = db.query(Report).filter(Report.id == report_id).first()
    if report is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")
    scan = db.query(Scan).filter(Scan.id == report.scan_id).first()
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Report not found")
    _load_scan_for_user(scan.id, user, db)
    if report.status != "ready" or not report.file_path:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT,
                            detail=f"Report is {report.status} and cannot be downloaded")
    log_audit(db, action="report.downloaded", entity_type="report", entity_id=report.id,
              user_id=user.id, organization_id=report.organization_id,
              ip_address=get_request_ip(request))
    db.commit()
    media = "application/pdf" if report.format == "pdf" else "application/json"
    return FileResponse(report.file_path, media_type=media,
                        filename=f"riskscope-report-{report.scan_id}.{report.format}")
