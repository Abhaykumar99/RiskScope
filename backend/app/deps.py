"""FastAPI dependencies: current user, org membership + RBAC (ARCH §7.3).

Role hierarchy: viewer < analyst < admin. Every org-scoped query is
filtered by organization_id (ARCH §4.2 rule 5); there is no endpoint that
returns cross-organisation data.
"""

from __future__ import annotations

import uuid

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.db import get_db
from app.models.auth import OrganizationMember, RevokedAccessToken, User
from app.security import decode_token

_bearer = HTTPBearer(auto_error=False)

ROLE_RANK = {"viewer": 1, "analyst": 2, "admin": 3}


def get_request_ip(request: Request) -> str | None:
    """Client IP for the audit log, or None if it is not a real IP
    (e.g. TestClient reports host 'testclient', which is not a valid inet)."""
    if not request.client:
        return None
    host = request.client.host
    try:
        import ipaddress

        ipaddress.ip_address(host)
    except ValueError:
        return None
    return host


def get_current_user(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: Session = Depends(get_db),
) -> User:
    if credentials is None or not credentials.credentials:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Not authenticated")
    try:
        payload = decode_token(credentials.credentials, expected_type="access")
    except jwt.PyJWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired token")
    # Revocation check (logout / password change).
    revoked = db.query(RevokedAccessToken).filter(RevokedAccessToken.jti == payload["jti"]).first()
    if revoked:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Token has been revoked")
    user = db.query(User).filter(User.id == uuid.UUID(payload["sub"])).first()
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired token")
    return user


def get_membership(org_id: uuid.UUID, user: User, db: Session) -> OrganizationMember:
    member = (
        db.query(OrganizationMember)
        .filter(OrganizationMember.organization_id == org_id, OrganizationMember.user_id == user.id)
        .first()
    )
    if member is None:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Not a member of this organization")
    return member


def require_org_role(min_role: str):
    """Dependency factory: caller must be a member with at least min_role.

    Returns (user, membership, org_id) for the path's org_id.
    """

    def _dep(org_id: uuid.UUID, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
        member = get_membership(org_id, user, db)
        if ROLE_RANK.get(member.role, 0) < ROLE_RANK[min_role]:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"This action requires the '{min_role}' role or higher",
            )
        return user, member, org_id

    return _dep


def require_repo_access(repo_id: uuid.UUID, user: User, db: Session, min_role: str = "viewer"):
    """Load a repository only if the user belongs to its organisation."""
    from app.models.repos import Repository

    repo = db.query(Repository).filter(Repository.id == repo_id, Repository.deleted_at.is_(None)).first()
    if repo is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Repository not found")
    member = get_membership(repo.organization_id, user, db)
    if ROLE_RANK.get(member.role, 0) < ROLE_RANK[min_role]:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Insufficient role for this action")
    return repo, member
