"""Append-only audit logging (SRS FR-44, ARCHITECTURE §4.2 rule 4).

Phase 1 implements these audit actions:
  user.register, user.login, user.login_failed, user.logout,
  user.email_verified, user.password_reset_requested,
  user.password_reset_completed, user.password_changed,
  auth.github_login, auth.github_linked,
  organization.created, member.role_changed,
  repository.created, repository.deleted,
  scan.created, scan.started, scan.completed, scan.failed, scan.cancelled
Not yet implemented (Phase 2+): finding.triage, score.override,
report.download, api_key.* — no such events exist in Phase 1.
"""

from __future__ import annotations

import uuid

from sqlalchemy.orm import Session

from app.models.misc import AuditLog


def log_audit(
    db: Session,
    *,
    action: str,
    entity_type: str,
    entity_id: uuid.UUID | str | None = None,
    user_id: uuid.UUID | str | None = None,
    organization_id: uuid.UUID | str | None = None,
    details: dict | None = None,
    ip_address: str | None = None,
) -> AuditLog:
    row = AuditLog(
        user_id=user_id,
        organization_id=organization_id,
        action=action,
        entity_type=entity_type,
        entity_id=entity_id,
        details=details,
        ip_address=ip_address,
    )
    db.add(row)
    return row
