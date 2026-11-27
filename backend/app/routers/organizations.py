"""Organisation router — ARCHITECTURE §9.2 (FR-41–FR-45 subset for Phase 1)."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import get_current_user, get_membership, get_request_ip, require_org_role
from app.models.auth import Organization, OrganizationMember, User
from app.models.misc import AuditLog
from app.schemas.repos import MemberOut, MemberRoleChange, OrganizationCreate, OrganizationOut
from app.services.audit import log_audit
from app.utils import new_org_for_user

router = APIRouter(prefix="/organizations", tags=["organizations"])


@router.get("", response_model=list[OrganizationOut])
def list_orgs(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    org_ids = [m.organization_id for m in
               db.query(OrganizationMember).filter(OrganizationMember.user_id == user.id).all()]
    orgs = db.query(Organization).filter(Organization.id.in_(org_ids),
                                         Organization.deleted_at.is_(None)).all()
    return [OrganizationOut(id=o.id, name=o.name, slug=o.slug, created_at=o.created_at) for o in orgs]


@router.post("", response_model=OrganizationOut, status_code=status.HTTP_201_CREATED)
def create_org(body: OrganizationCreate, db: Session = Depends(get_db),
               user: User = Depends(get_current_user)):
    org = new_org_for_user(db, user, body.name)
    log_audit(db, action="organization.created", entity_type="organization",
              entity_id=org.id, user_id=user.id, organization_id=org.id)
    db.commit()
    return OrganizationOut(id=org.id, name=org.name, slug=org.slug, created_at=org.created_at)


@router.get("/{org_id}", response_model=OrganizationOut)
def get_org(org_id: uuid.UUID, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    get_membership(org_id, user, db)
    org = db.query(Organization).filter(Organization.id == org_id).first()
    return OrganizationOut(id=org.id, name=org.name, slug=org.slug, created_at=org.created_at)


@router.get("/{org_id}/members", response_model=list[MemberOut])
def list_members(org_id: uuid.UUID, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    get_membership(org_id, user, db)
    rows = db.query(OrganizationMember).filter(OrganizationMember.organization_id == org_id).all()
    out = []
    for m in rows:
        u = db.query(User).filter(User.id == m.user_id).first()
        out.append(MemberOut(user_id=m.user_id, email=u.email if u else "", full_name=u.full_name if u else "",
                            role=m.role, created_at=m.created_at))
    return out


@router.patch("/{org_id}/members/{member_user_id}")
def change_role(org_id: uuid.UUID, member_user_id: uuid.UUID, body: MemberRoleChange,
                request: Request, db: Session = Depends(get_db),
                ctx=Depends(require_org_role("admin"))):
    user, _member, _org = ctx
    row = db.query(OrganizationMember).filter(
        OrganizationMember.organization_id == org_id,
        OrganizationMember.user_id == member_user_id).first()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Member not found")
    old_role = row.role
    row.role = body.role
    log_audit(db, action="member.role_changed", entity_type="organization", entity_id=org_id,
              user_id=user.id, organization_id=org_id,
              details={"target_user_id": str(member_user_id), "old_role": old_role, "new_role": body.role},
              ip_address=get_request_ip(request))
    db.commit()
    return {"detail": "Role updated", "user_id": str(member_user_id), "role": body.role}


@router.get("/{org_id}/audit-log")
def audit_log(org_id: uuid.UUID, action: str | None = None, user_id: uuid.UUID | None = None,
              page: int = 1, size: int = 20, db: Session = Depends(get_db),
              ctx=Depends(require_org_role("admin"))):
    """Admin-only audit-log view (FR-45). Entries are immutable: no
    update/delete endpoint exists."""
    _user, _member, _org = ctx
    q = db.query(AuditLog).filter(AuditLog.organization_id == org_id)
    if action:
        q = q.filter(AuditLog.action == action)
    if user_id:
        q = q.filter(AuditLog.user_id == user_id)
    total = q.count()
    rows = q.order_by(AuditLog.created_at.desc()).offset((page - 1) * size).limit(min(size, 100)).all()
    return {
        "total": total, "page": page, "size": size,
        "items": [{
            "id": str(r.id), "action": r.action, "entity_type": r.entity_type,
            "entity_id": str(r.entity_id) if r.entity_id else None,
            "user_id": str(r.user_id) if r.user_id else None,
            "details": r.details, "ip_address": str(r.ip_address) if r.ip_address else None,
            "created_at": r.created_at.isoformat(),
        } for r in rows],
    }
