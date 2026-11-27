"""Password hashing, JWT issue/verify, Fernet encryption, token hashing.

Rules (THREAT_MODEL §5.9, SRS FR-02/FR-05):
- Passwords: Argon2id only, never logged, never stored in any other form.
- JWT: HS256 with an explicit algorithm, never alg=none; issuer + expiry
  validated on every request. Access 15 min, refresh 7 days (rotating).
- Refresh tokens are stored only as SHA-256 hashes in the DB (see
  services/tokens.py); the raw value only ever travels in an HttpOnly cookie.
- OAuth tokens at rest: Fernet (AES-128-CBC + HMAC) with a key from env.
- No function in this module logs a password, token, or secret.
"""

from __future__ import annotations

import hashlib
import secrets
import uuid
from datetime import datetime, timedelta, timezone

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken

from app.config import settings

_ph = PasswordHasher()  # Argon2id defaults (OWASP-recommended params)

REFRESH_COOKIE_NAME = "riskscope_refresh"
REFRESH_COOKIE_PATH = "/api/v1/auth"


# ---------------------------------------------------------------- passwords
def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(password: str, password_hash: str | None) -> bool:
    if not password_hash:
        return False
    try:
        return _ph.verify(password_hash, password)
    except VerifyMismatchError:
        return False
    except Exception:
        return False


def validate_password_policy(password: str) -> str | None:
    """Return an error string if the password violates FR-02, else None."""
    if len(password) < 10:
        return "Password must be at least 10 characters long."
    if not any(c.isupper() for c in password):
        return "Password must contain at least one uppercase letter."
    if not any(c.islower() for c in password):
        return "Password must contain at least one lowercase letter."
    if not any(c.isdigit() for c in password):
        return "Password must contain at least one digit."
    if not any(not c.isalnum() for c in password):
        return "Password must contain at least one special character."
    return None


# ------------------------------------------------------------------- tokens
def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def new_jti() -> str:
    return str(uuid.uuid4())


def new_family_id() -> str:
    return str(uuid.uuid4())


def generate_raw_token(nbytes: int = 32) -> str:
    """URL-safe random token (email verification, password reset, PKCE state)."""
    return secrets.token_urlsafe(nbytes)


def hash_token(raw: str) -> str:
    """SHA-256 of a token value — what is stored in the DB. Never store raw."""
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def create_access_token(*, user_id: str, org_id: str | None, role: str | None, jti: str | None = None) -> tuple[str, str]:
    jti = jti or new_jti()
    now = utcnow()
    payload = {
        "sub": user_id,
        "org_id": org_id,
        "role": role,
        "type": "access",
        "jti": jti,
        "iss": settings.JWT_ISSUER,
        "iat": now,
        "exp": now + timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES),
    }
    return jwt.encode(payload, settings.secret_key, algorithm=settings.JWT_ALGORITHM), jti


def create_refresh_token(*, user_id: str, family_id: str, jti: str | None = None) -> tuple[str, str]:
    jti = jti or new_jti()
    now = utcnow()
    payload = {
        "sub": user_id,
        "family": family_id,
        "type": "refresh",
        "jti": jti,
        "iss": settings.JWT_ISSUER,
        "iat": now,
        "exp": now + timedelta(days=settings.REFRESH_TOKEN_EXPIRE_DAYS),
    }
    return jwt.encode(payload, settings.secret_key, algorithm=settings.JWT_ALGORITHM), jti


def decode_token(token: str, *, expected_type: str) -> dict:
    """Decode + validate signature, expiry, issuer, algorithm and type.

    Raises jwt.PyJWTError (incl. ExpiredSignatureError) on any failure.
    Explicitly rejects alg=none: PyJWT only accepts the configured HS256.
    """
    payload = jwt.decode(
        token,
        settings.secret_key,
        algorithms=[settings.JWT_ALGORITHM],
        issuer=settings.JWT_ISSUER,
        options={"require": ["exp", "iat", "iss", "sub", "jti", "type"]},
    )
    if payload.get("type") != expected_type:
        raise jwt.InvalidTokenError(f"expected {expected_type} token")
    return payload


# ------------------------------------------------------- Fernet (at rest)
def fernet() -> Fernet:
    return Fernet(settings.fernet_key)


def encrypt_value(plaintext: str) -> str:
    return fernet().encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_value(ciphertext: str) -> str:
    try:
        return fernet().decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except InvalidToken as exc:
        raise ValueError("Stored encrypted value cannot be decrypted (key mismatch?)") from exc
