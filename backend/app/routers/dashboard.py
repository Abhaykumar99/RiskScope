"""Dashboard router (SRS FR-31).

Aggregates the organisation's scans and findings. If any recent scan is
``partial``, the response names the degraded engines (FR-31 degraded
indicator) instead of hiding them.
"""

from __future__ import annotations

import uuid
from collections import Counter

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import get_current_user
from app.models.auth import OrganizationMember, User
from app.models.findings import Finding, RiskScore
from app.models.repos import Repository, Scan
from app.routers.scans import finding_out

router = APIRouter(tags=["dashboard"])


@router.get("/organizations/{org_id}/dashboard")
def get_dashboard(org_id: uuid.UUID, db: Session = Depends(get_db),
                  user: User = Depends(get_current_user)):
    member = db.query(OrganizationMember).filter(
        OrganizationMember.organization_id == org_id,
        OrganizationMember.user_id == user.id).first()
    if member is None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="Not a member of this organization")
    repos = (db.query(Repository)
             .filter(Repository.organization_id == org_id,
                     Repository.deleted_at.is_(None)).all())
    repo_ids = [r.id for r in repos]
    scans = (db.query(Scan).filter(Scan.repository_id.in_(repo_ids))
             .order_by(Scan.created_at.desc()).all()) if repo_ids else []
    scan_ids = [s.id for s in scans]
    findings = (db.query(Finding).filter(Finding.scan_id.in_(scan_ids)).all()) if scan_ids else []
    by_severity = Counter(f.severity for f in findings)
    risk_rows = (db.query(RiskScore).join(Finding, RiskScore.finding_id == Finding.id)
                 .filter(Finding.scan_id.in_(scan_ids)).all()) if scan_ids else []
    by_band = Counter(r.risk_band for r in risk_rows)
    top = (db.query(Finding).join(RiskScore, RiskScore.finding_id == Finding.id)
           .filter(Finding.scan_id.in_(scan_ids))
           .order_by(RiskScore.final_score.desc()).limit(10).all()) if scan_ids else []
    repo_by_id = {r.id: r for r in repos}
    history = []
    for s in scans[:10]:
        repo = repo_by_id.get(s.repository_id)
        history.append({
            "id": str(s.id), "repository_id": str(s.repository_id),
            "repository_name": repo.name if repo else None,
            "status": s.status, "error_message": s.error_message,
            "commit_sha": s.commit_sha, "created_at": s.created_at.isoformat(),
            "started_at": s.started_at.isoformat() if s.started_at else None,
            "finished_at": s.finished_at.isoformat() if s.finished_at else None,
        })
    latest_per_repo = {}
    for s in scans:
        key = str(s.repository_id)
        if key not in latest_per_repo:
            latest_per_repo[key] = {"scan_id": str(s.id), "status": s.status,
                                    "finished_at": s.finished_at.isoformat() if s.finished_at else None}
    degraded = sorted({(s.error_message or "").split("failed engines: ")[-1].split(".")[0]
                       for s in scans if s.status == "partial" and s.error_message})
    return {
        "organization_id": str(org_id),
        "total_repositories": len(repos),
        "total_scans": len(scans),
        "total_findings": len(findings),
        "findings_by_severity": dict(by_severity),
        "findings_by_risk_band": dict(by_band),
        "top_10_riskiest": [finding_out(f, db) for f in top],
        "scan_history": history,
        "latest_scan_per_repository": latest_per_repo,
        "degraded": degraded,
        "scans_by_status": dict(Counter(s.status for s in scans)),
    }
