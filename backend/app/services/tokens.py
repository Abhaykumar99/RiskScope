"""Refresh-token family management (FR-05, FR-06; THREAT_MODEL §5.9).

- Issue: creates a refresh_tokens row (hash only) in a new family, plus the
  access token's jti is recorded on the row so logout / password-change can
  revoke the paired access token too.
- Rotate: the presented token row is revoked and replaced by a new row in
  the same family; the old token can never be used again.
- Reuse detection: presenting an already-revoked (rotated) token revokes
  the ENTIRE family — a stolen refresh token is useless after first reuse.
- Revoke family / revoke all for user: used by logout, session revoke,
  password change (FR-06, C-JWT-4).
"""

from __future__ import annotations

import uuid
from datetime import timedelta

from sqlalchemy.orm import Session

from app.models.auth import RefreshToken, RevokedAccessToken
from app.security import create_access_token, create_refresh_token, hash_token, new_family_id, utcnow


class RefreshReuseError(Exception):
    """A revoked/rotated refresh token was presented — possible theft."""


class RefreshTokenService:
    def __init__(self, db: Session):
        self.db = db

    def issue_pair(self, *, user_id, org_id, role, ip_address: str | None = None):
        """Issue a fresh access + refresh pair. Returns (access, refresh, access_jti, refresh_jti, family_id)."""
        family_id = new_family_id()
        access_token, access_jti = create_access_token(user_id=str(user_id), org_id=org_id, role=role)
        refresh_token, refresh_jti = create_refresh_token(user_id=str(user_id), family_id=family_id)
        self._store_refresh(user_id, family_id, refresh_token, refresh_jti, access_jti, ip_address)
        self.db.commit()
        return access_token, refresh_token, access_jti, refresh_jti, family_id

    def _store_refresh(self, user_id, family_id, raw_token, jti, access_jti, ip_address):
        from app.config import settings

        row = RefreshToken(
            user_id=user_id,
            family_id=uuid.UUID(family_id),
            token_hash=hash_token(raw_token),
            jti=jti,
            access_jti=access_jti,
            expires_at=utcnow() + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
            ip_address=ip_address,
        )
        self.db.add(row)
        return row

    def rotate(self, *, raw_refresh_token: str, user_id, org_id, role, ip_address: str | None = None):
        """Rotate a presented refresh token.

        Returns (new_access, new_refresh) or raises RefreshReuseError /
        ValueError("invalid refresh token").
        """
        token_hash = hash_token(raw_refresh_token)
        row = self.db.query(RefreshToken).filter(RefreshToken.token_hash == token_hash).first()
        if row is None:
            raise ValueError("invalid refresh token")
        if row.revoked_at is not None:
            # Reuse of an already-rotated token: revoke the whole family.
            self.revoke_family(row.family_id)
            self.db.commit()
            raise RefreshReuseError("refresh token reuse detected; family revoked")
        if row.expires_at < utcnow():
            raise ValueError("refresh token expired")
        if str(row.user_id) != str(user_id):
            raise ValueError("invalid refresh token")

        # Revoke the old token, issue a new one in the same family.
        row.revoked_at = utcnow()
        row.last_used_at = utcnow()
        access_token, access_jti = create_access_token(user_id=str(user_id), org_id=org_id, role=role)
        new_refresh, new_jti = create_refresh_token(user_id=str(user_id), family_id=str(row.family_id))
        self._store_refresh(user_id, str(row.family_id), new_refresh, new_jti, access_jti, ip_address)
        row.replaced_by_jti = new_jti
        self.db.commit()
        return access_token, new_refresh

    def revoke_family(self, family_id) -> None:
        rows = (
            self.db.query(RefreshToken)
            .filter(RefreshToken.family_id == family_id, RefreshToken.revoked_at.is_(None))
            .all()
        )
        for row in rows:
            row.revoked_at = utcnow()
            if row.access_jti:
                self._revoke_access_jti(row.user_id, row.access_jti)

    def revoke_token(self, raw_refresh_token: str) -> None:
        row = self.db.query(RefreshToken).filter(RefreshToken.token_hash == hash_token(raw_refresh_token)).first()
        if row and row.revoked_at is None:
            row.revoked_at = utcnow()
            if row.access_jti:
                self._revoke_access_jti(row.user_id, row.access_jti)
            self.db.commit()

    def revoke_all_for_user(self, user_id) -> None:
        rows = (
            self.db.query(RefreshToken)
            .filter(RefreshToken.user_id == user_id, RefreshToken.revoked_at.is_(None))
            .all()
        )
        for row in rows:
            row.revoked_at = utcnow()
            if row.access_jti:
                self._revoke_access_jti(user_id, row.access_jti)
        self.db.commit()

    def _revoke_access_jti(self, user_id, jti: str) -> None:
        exists = self.db.query(RevokedAccessToken).filter(RevokedAccessToken.jti == jti).first()
        if exists:
            return
        self.db.add(
            RevokedAccessToken(
                jti=jti,
                user_id=user_id,
                expires_at=utcnow() + timedelta(minutes=30),
            )
        )

    def active_sessions(self, user_id):
        """Non-revoked, unexpired refresh tokens = active sessions (FR-06)."""
        return (
            self.db.query(RefreshToken)
            .filter(
                RefreshToken.user_id == user_id,
                RefreshToken.revoked_at.is_(None),
                RefreshToken.expires_at > utcnow(),
            )
            .order_by(RefreshToken.created_at.desc())
            .all()
        )
