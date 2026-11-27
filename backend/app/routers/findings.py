"""Findings router — ARCHITECTURE §9.5 (FR-32–FR-34, FR-27).

Phase 3: list/detail serve real findings with risk scores, reachability
labels + chains, evidence, and the full risk breakdown. PATCH implements
triage (FR-34): Analyst/Admin only, audited; an override of the risk
score is NOT implemented here (FR-28 is Should — recorded as a gap in
docs/PHASE3_REPORT.md, not faked).
"""

from __future__ import annotations

import json
import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import get_current_user, get_request_ip
from app.models.auth import OrganizationMember, User
from app.models.findings import Evidence, Finding, Reachability, RiskScore
from app.routers.scans import finding_out
from app.security import utcnow
from app.services.audit import log_audit

router = APIRouter(tags=["findings"])

_DB_TO_SRS_LABEL = {"reachable": "reachable", "unknown": "possibly-reachable",
                    "unreachable": "unreachable"}


class TriageBody(BaseModel):
    status: str
    triage_note: str | None = None


def _member_role(db: Session, org_id: uuid.UUID, user: User) -> str | None:
    member = db.query(OrganizationMember).filter(
        OrganizationMember.organization_id == org_id,
        OrganizationMember.user_id == user.id).first()
    return member.role if member else None


def _finding_detail(db: Session, finding: Finding) -> dict:
    out = finding_out(finding, db)
    evidences = db.query(Evidence).filter(Evidence.finding_id == finding.id).all()
    out["evidences"] = [
        {"id": str(e.id), "evidence_type": e.evidence_type, "scanner": e.scanner,
         "file_path": e.file_path, "line_start": e.line_start,
         "line_end": e.line_end, "snippet": e.snippet,
         "raw_output": e.raw_output}
        for e in evidences]
    rs = db.query(RiskScore).filter(RiskScore.finding_id == finding.id).first()
    out["risk_breakdown"] = rs.breakdown if rs is not None else None
    from app.services.fix_guidance import fix_guidance
    out["fix_guidance"] = fix_guidance(out)
    reach = db.query(Reachability).filter(Reachability.finding_id == finding.id).first()
    if reach is not None:
        try:
            detail = json.loads(reach.analysis_detail or "{}")
            out["reachability"] = {
                "label": detail.get("label", _DB_TO_SRS_LABEL.get(reach.reachability_status)),
                "chain": detail.get("chain", []),
                "reason": detail.get("reason", "")}
        except (json.JSONDecodeError, AttributeError):
            out["reachability"] = {
                "label": _DB_TO_SRS_LABEL.get(reach.reachability_status, "possibly-reachable"),
                "chain": [], "reason": ""}
    else:
        out["reachability"] = None
    return out


@router.get("/organizations/{org_id}/findings")
def list_org_findings(org_id: uuid.UUID, page: int = 1, size: int = 20,
                      severity: str | None = None, scanner: str | None = None,
                      finding_status: str | None = None, search: str | None = None,
                      db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """Org-wide findings, risk-score ordered (FR-29), with filters."""
    if _member_role(db, org_id, user) is None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not a member of this organization")
    q = db.query(Finding).filter(Finding.organization_id == org_id)
    if severity:
        q = q.filter(Finding.severity == severity)
    if scanner:
        q = q.filter(Finding.scanner == scanner)
    if finding_status:
        q = q.filter(Finding.status == finding_status)
    if search:
        q = q.filter(Finding.title.ilike(f"%{search}%") |
                     Finding.file_path.ilike(f"%{search}%"))
    total = q.count()
    rows = (q.outerjoin(RiskScore, RiskScore.finding_id == Finding.id)
            .order_by(RiskScore.final_score.desc().nulls_last(),
                      Finding.created_at.desc())
            .offset((page - 1) * size).limit(size).all())
    return {"total": total, "page": page, "size": size,
            "items": [finding_out(f, db) for f in rows]}


@router.get("/findings/{finding_id}")
def get_finding(finding_id: uuid.UUID, db: Session = Depends(get_db),
                user: User = Depends(get_current_user)):
    finding = db.query(Finding).filter(Finding.id == finding_id).first()
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
    if _member_role(db, finding.organization_id, user) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
    return _finding_detail(db, finding)


@router.patch("/findings/{finding_id}")
def triage_finding(finding_id: uuid.UUID, body: TriageBody, request: Request,
                   db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    """FR-34: Analyst/Admin changes triage status; the change is audited."""
    finding = db.query(Finding).filter(Finding.id == finding_id).first()
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
    role = _member_role(db, finding.organization_id, user)
    if role is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Finding not found")
    if role not in ("admin", "analyst"):
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="Only Analysts and Admins can triage findings")
    allowed = {"open", "confirmed", "false_positive", "suppressed", "resolved"}
    if body.status not in allowed:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                            detail=f"status must be one of {sorted(allowed)}")
    old_status = finding.status
    finding.status = body.status
    if body.triage_note is not None:
        finding.triage_note = body.triage_note
    finding.triaged_by = user.id
    finding.triaged_at = utcnow()
    log_audit(db, action="finding.triaged", entity_type="finding", entity_id=finding.id,
              user_id=user.id, organization_id=finding.organization_id,
              details={"old_status": old_status, "new_status": body.status},
              ip_address=get_request_ip(request))
    db.commit()
    return _finding_detail(db, finding)
