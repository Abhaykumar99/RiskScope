"""Scan router — ARCHITECTURE §9.4 (FR-47 lifecycle subset for Phase 1)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import get_current_user, get_request_ip
from app.models.auth import User
from app.models.repos import Repository, Scan
from app.schemas.repos import ScanOut, ScanStatusOut
from app.security import utcnow
from app.services.audit import log_audit

router = APIRouter(prefix="/scans", tags=["scans"])


def _load_scan_for_user(scan_id: uuid.UUID, user: User, db: Session) -> Scan:
    from app.models.auth import OrganizationMember

    scan = db.query(Scan).filter(Scan.id == scan_id).first()
    if scan is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    repo = db.query(Repository).filter(Repository.id == scan.repository_id).first()
    member = db.query(OrganizationMember).filter(
        OrganizationMember.organization_id == repo.organization_id,
        OrganizationMember.user_id == user.id).first()
    if member is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Scan not found")
    return scan


def _scan_out(scan: Scan) -> ScanOut:
    return ScanOut(
        id=scan.id, repository_id=scan.repository_id, triggered_by=scan.triggered_by,
        status=scan.status, trigger_type=scan.trigger_type,
        scanner_versions=scan.scanner_versions or {}, error_message=scan.error_message,
        commit_sha=scan.commit_sha, archive_checksum=scan.archive_checksum,
        source_filename=scan.source_filename, started_at=scan.started_at,
        finished_at=scan.finished_at, created_at=scan.created_at)


@router.get("", response_model=list[ScanOut])
def list_all_scans(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """Global scan list for the signed-in user's organisations (newest
    first). The frontend falls back to per-repository lists when this
    endpoint is absent; now it exists, so the fallback is unused."""
    from app.models.auth import OrganizationMember

    org_ids = [m.organization_id for m in db.query(OrganizationMember).filter(
        OrganizationMember.user_id == user.id).all()]
    repo_ids = [r.id for r in db.query(Repository).filter(
        Repository.organization_id.in_(org_ids)).all()] if org_ids else []
    rows = (db.query(Scan).filter(Scan.repository_id.in_(repo_ids))
            .order_by(Scan.created_at.desc()).limit(100).all()) if repo_ids else []
    return [_scan_out(s) for s in rows]


@router.get("/{scan_id}", response_model=ScanOut)
def get_scan(scan_id: uuid.UUID, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    return _scan_out(_load_scan_for_user(scan_id, user, db))


@router.get("/{scan_id}/status", response_model=ScanStatusOut)
def get_scan_status(scan_id: uuid.UUID, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    scan = _load_scan_for_user(scan_id, user, db)
    return ScanStatusOut(id=scan.id, status=scan.status, error_message=scan.error_message,
                         started_at=scan.started_at, finished_at=scan.finished_at)


@router.post("/{scan_id}/cancel")
def cancel_scan(scan_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                user: User = Depends(get_current_user)):
    scan = _load_scan_for_user(scan_id, user, db)
    if scan.status not in ("queued", "running"):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT,
                            detail=f"Scan in status '{scan.status}' cannot be cancelled")
    scan.status = "cancelled"
    scan.finished_at = utcnow()
    repo = db.query(Repository).filter(Repository.id == scan.repository_id).first()
    log_audit(db, action="scan.cancelled", entity_type="scan", entity_id=scan.id,
              user_id=user.id, organization_id=repo.organization_id if repo else None,
              ip_address=get_request_ip(request))
    db.commit()
    return {"detail": "Scan cancelled", "status": "cancelled"}


@router.delete("/{scan_id}")
def delete_scan(scan_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                user: User = Depends(get_current_user)):
    """FR-49 subset: delete a scan record (findings cascade). Only for
    terminal scans; an active scan must be cancelled first."""
    scan = _load_scan_for_user(scan_id, user, db)
    if scan.status in ("queued", "running"):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT,
                            detail="Cancel the scan before deleting it")
    repo = db.query(Repository).filter(Repository.id == scan.repository_id).first()
    log_audit(db, action="scan.deleted", entity_type="scan", entity_id=scan.id,
              user_id=user.id, organization_id=repo.organization_id if repo else None,
              ip_address=get_request_ip(request))
    db.delete(scan)
    db.commit()
    return {"detail": "Scan deleted"}


@router.get("/{scan_id}/findings")
def scan_findings(scan_id: uuid.UUID, page: int = 1, size: int = 20,
                  severity: str | None = None, scanner: str | None = None,
                  db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """List findings for a scan (Phase 2+: real rows from the scanners).

    Sorted by created order here; Phase 3 adds risk-score ordering.
    Full filters (band, status, reachability, search) land in Phase 4.
    """
    from app.models.findings import Finding, RiskScore

    _load_scan_for_user(scan_id, user, db)
    q = db.query(Finding).filter(Finding.scan_id == scan_id)
    if severity:
        q = q.filter(Finding.severity == severity)
    if scanner:
        q = q.filter(Finding.scanner == scanner)
    total = q.count()
    # Phase 3 (FR-29): default order is risk score descending; findings
    # without a score (e.g. unscored legacy rows) sort last.
    rows = (q.outerjoin(RiskScore, RiskScore.finding_id == Finding.id)
            .order_by(RiskScore.final_score.desc().nulls_last(),
                      Finding.created_at.desc())
            .offset((page - 1) * size).limit(size).all())
    return {"total": total, "page": page, "size": size,
            "items": [finding_out(f, db) for f in rows]}


def finding_out(f, db=None) -> dict:
    """Serialise a Finding row (shared with the findings router).

    Includes the risk score + band when scored (Phase 3), else None.
    """
    out = {
        "id": str(f.id), "scan_id": str(f.scan_id),
        "repository_id": str(f.repository_id),
        "organization_id": str(f.organization_id),
        "scanner": f.scanner, "rule_id": f.rule_id, "title": f.title,
        "description": f.description, "severity": f.severity,
        "status": f.status, "category": f.category,
        "file_path": f.file_path, "line_start": f.line_start,
        "line_end": f.line_end, "fingerprint": f.fingerprint,
        "triage_note": f.triage_note,
        "created_at": f.created_at.isoformat() if f.created_at else None,
        "updated_at": f.updated_at.isoformat() if f.updated_at else None,
        "risk_score": None, "risk_band": None,
    }
    if db is not None:
        from app.models.findings import RiskScore
        rs = db.query(RiskScore).filter(RiskScore.finding_id == f.id).first()
        if rs is not None:
            out["risk_score"] = float(rs.final_score)
            out["risk_band"] = rs.risk_band
    return out
