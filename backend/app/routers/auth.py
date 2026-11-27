"""Auth router — SRS FR-01–FR-07, ARCHITECTURE §9.1.

Endpoints:
  POST /auth/register, POST /auth/login, POST /auth/refresh,
  POST /auth/logout, GET /auth/me, POST /auth/verify-email,
  POST /auth/resend-verification, POST /auth/password-reset,
  POST /auth/password-reset/confirm, POST /auth/password-change,
  GET /auth/sessions, DELETE /auth/sessions/{id},
  GET /auth/github, GET /auth/github/callback

Login errors are generic ("Invalid email or password") for existing and
non-existing emails alike; lockout is tracked per email for ANY email so
the lockout response does not reveal existence either. Passwords and
tokens are never logged.
"""

from __future__ import annotations

import base64
import hashlib
import uuid
from datetime import timedelta

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session

from app.config import settings
from app.db import get_db
from app.deps import get_current_user, get_request_ip
from app.models.auth import (
    EmailVerificationToken,
    GithubOAuthAccount,
    LoginAttempt,
    OAuthState,
    Organization,
    OrganizationMember,
    PasswordResetToken,
    RefreshToken,
    User,
)
from app.schemas.auth import (
    LoginRequest,
    LoginResponse,
    PasswordChangeRequest,
    PasswordResetConfirmRequest,
    PasswordResetRequest,
    PasswordResetResponse,
    RegisterRequest,
    RegisterResponse,
    ResendVerificationRequest,
    SessionOut,
    UserOut,
    VerifyEmailRequest,
)
from app.security import (
    REFRESH_COOKIE_NAME,
    REFRESH_COOKIE_PATH,
    decode_token,
    generate_raw_token,
    hash_password,
    hash_token,
    utcnow,
    validate_password_policy,
    verify_password,
)
from app.services.audit import log_audit
from app.services.email import (
    password_reset_email_body,
    send_email,
    verification_email_body,
)
from app.services.tokens import RefreshReuseError, RefreshTokenService
from app.utils import new_org_for_user

router = APIRouter(prefix="/auth", tags=["auth"])

GENERIC_LOGIN_ERROR = "Invalid email or password"
LOCKOUT_MESSAGE = "Too many failed login attempts. Try again later."


# ------------------------------------------------------------------ helpers
def _set_refresh_cookie(response: Response, refresh_token: str) -> None:
    response.set_cookie(
        REFRESH_COOKIE_NAME,
        refresh_token,
        httponly=True,
        secure=settings.ENVIRONMENT == "production",
        samesite="lax",
        path=REFRESH_COOKIE_PATH,
        max_age=settings.REFRESH_TOKEN_EXPIRE_DAYS * 86400,
    )


def _clear_refresh_cookie(response: Response) -> None:
    response.delete_cookie(REFRESH_COOKIE_NAME, path=REFRESH_COOKIE_PATH)


def _primary_org_role(db: Session, user: User) -> tuple[str | None, str | None]:
    member = (
        db.query(OrganizationMember)
        .filter(OrganizationMember.user_id == user.id)
        .order_by(OrganizationMember.created_at)
        .first()
    )
    if member is None:
        return None, None
    return str(member.organization_id), member.role


def _issue_session(db: Session, user: User, ip: str | None):
    org_id, role = _primary_org_role(db, user)
    access, refresh, _aj, _rj, _fam = RefreshTokenService(db).issue_pair(
        user_id=user.id, org_id=org_id, role=role, ip_address=ip
    )
    return access, refresh


def _create_verification_token(db: Session, user: User) -> str:
    raw = generate_raw_token()
    db.add(
        EmailVerificationToken(
            user_id=user.id,
            token_hash=hash_token(raw),
            expires_at=utcnow() + timedelta(hours=settings.EMAIL_VERIFICATION_EXPIRE_HOURS),
        )
    )
    db.commit()
    return raw


def _record_failed_login(db: Session, email: str) -> None:
    now = utcnow()
    row = db.query(LoginAttempt).filter(LoginAttempt.email == email).first()
    if row is None:
        row = LoginAttempt(email=email, failures=1, window_started_at=now)
        db.add(row)
    else:
        if row.window_started_at and (now - row.window_started_at) > timedelta(minutes=15):
            row.failures = 1
            row.window_started_at = now
            row.locked_until = None
        else:
            row.failures += 1
            if row.failures >= settings.LOGIN_MAX_FAILURES:
                row.locked_until = now + timedelta(minutes=settings.LOGIN_LOCKOUT_MINUTES)
    db.commit()


def _check_lockout(db: Session, email: str) -> None:
    row = db.query(LoginAttempt).filter(LoginAttempt.email == email).first()
    if row and row.locked_until and row.locked_until > utcnow():
        raise HTTPException(status_code=status.HTTP_429_TOO_MANY_REQUESTS, detail=LOCKOUT_MESSAGE)


def _clear_failed_logins(db: Session, email: str) -> None:
    db.query(LoginAttempt).filter(LoginAttempt.email == email).delete()
    db.commit()


# ----------------------------------------------------------------- register
@router.post("/register", response_model=RegisterResponse, status_code=status.HTTP_201_CREATED)
def register(body: RegisterRequest, request: Request, db: Session = Depends(get_db)):
    email = body.email.lower()
    policy_error = validate_password_policy(body.password)
    if policy_error:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=policy_error)
    existing = db.query(User).filter(User.email == email).first()
    if existing:
        # No account enumeration (UC-01 alt flow 2a): identical response.
        return RegisterResponse(user_id=existing.id, email=email)
    user = User(email=email, password_hash=hash_password(body.password), full_name=body.full_name)
    db.add(user)
    db.flush()
    new_org_for_user(db, user, f"{body.full_name}'s organization")
    raw_token = _create_verification_token(db, user)
    send_email(email, "Verify your RiskScope email", verification_email_body(raw_token))
    log_audit(db, action="user.register", entity_type="user", entity_id=user.id,
              user_id=user.id, ip_address=get_request_ip(request))
    db.commit()
    resp = RegisterResponse(user_id=user.id, email=email)
    if settings.RISKSCOPE_DEV_EMAIL_TOKENS:
        resp.dev_verification_token = raw_token
    return resp


@router.post("/verify-email")
def verify_email(body: VerifyEmailRequest, request: Request, db: Session = Depends(get_db)):
    row = db.query(EmailVerificationToken).filter(EmailVerificationToken.token_hash == hash_token(body.token)).first()
    if row is None or row.used_at is not None or row.expires_at < utcnow():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired verification token")
    user = db.query(User).filter(User.id == row.user_id).first()
    if user is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired verification token")
    row.used_at = utcnow()
    user.email_verified = True
    user.email_verified_at = utcnow()
    user.is_active = True
    log_audit(db, action="user.email_verified", entity_type="user", entity_id=user.id,
              user_id=user.id, ip_address=get_request_ip(request))
    db.commit()
    return {"detail": "Email verified. You can now sign in."}


@router.post("/resend-verification")
def resend_verification(body: ResendVerificationRequest, db: Session = Depends(get_db)):
    email = body.email.lower()
    user = db.query(User).filter(User.email == email).first()
    if user is not None and not user.email_verified:
        raw = _create_verification_token(db, user)
        send_email(email, "Verify your RiskScope email", verification_email_body(raw))
        if settings.RISKSCOPE_DEV_EMAIL_TOKENS:
            return {"detail": "If this email is registered, a verification link has been sent.",
                    "dev_verification_token": raw}
    return {"detail": "If this email is registered, a verification link has been sent."}


# -------------------------------------------------------------------- login
@router.post("/login", response_model=LoginResponse)
def login(body: LoginRequest, request: Request, response: Response, db: Session = Depends(get_db)):
    email = body.email.lower()
    ip = get_request_ip(request)
    _check_lockout(db, email)
    user = db.query(User).filter(User.email == email).first()
    if user is None or not verify_password(body.password, user.password_hash):
        _record_failed_login(db, email)
        log_audit(db, action="user.login_failed", entity_type="user", entity_id=user.id if user else None,
                  user_id=user.id if user else None, ip_address=ip,
                  details={"reason": "bad credentials"})
        db.commit()
        # Generic error — identical for existing and non-existing emails.
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=GENERIC_LOGIN_ERROR)
    if not user.is_active:
        _record_failed_login(db, email)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail=GENERIC_LOGIN_ERROR)
    if not user.email_verified:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Email not verified. Please check your inbox for the verification link.",
        )
    _clear_failed_logins(db, email)
    user.last_login_at = utcnow()
    access, refresh = _issue_session(db, user, ip)
    log_audit(db, action="user.login", entity_type="user", entity_id=user.id, user_id=user.id, ip_address=ip)
    db.commit()
    _set_refresh_cookie(response, refresh)
    orgs = [
        {"organization_id": str(m.organization_id), "role": m.role}
        for m in db.query(OrganizationMember).filter(OrganizationMember.user_id == user.id).all()
    ]
    return LoginResponse(
        access_token=access,
        expires_in=settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60,
        user_id=user.id,
        email=user.email,
        organizations=orgs,
    )


@router.post("/refresh")
def refresh(request: Request, response: Response, db: Session = Depends(get_db)):
    raw = request.cookies.get(REFRESH_COOKIE_NAME)
    if not raw:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="No refresh token")
    try:
        payload = decode_token(raw, expected_type="refresh")
    except jwt.PyJWTError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired refresh token")
    user = db.query(User).filter(User.id == uuid.UUID(payload["sub"])).first()
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired refresh token")
    org_id, role = _primary_org_role(db, user)
    try:
        access, new_refresh = RefreshTokenService(db).rotate(
            raw_refresh_token=raw, user_id=user.id, org_id=org_id, role=role,
            ip_address=get_request_ip(request),
        )
    except RefreshReuseError:
        _clear_refresh_cookie(response)
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Refresh token reuse detected; all sessions revoked")
    except ValueError:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired refresh token")
    _set_refresh_cookie(response, new_refresh)
    return {"access_token": access, "token_type": "bearer",
            "expires_in": settings.ACCESS_TOKEN_EXPIRE_MINUTES * 60}


@router.post("/logout")
def logout(request: Request, response: Response, db: Session = Depends(get_db),
           user: User = Depends(get_current_user)):
    raw = request.cookies.get(REFRESH_COOKIE_NAME)
    if raw:
        RefreshTokenService(db).revoke_token(raw)
    # Also revoke the presented access token.
    auth = request.headers.get("Authorization", "")
    if auth.lower().startswith("bearer "):
        try:
            payload = decode_token(auth[7:], expected_type="access")
            RefreshTokenService(db)._revoke_access_jti(user.id, payload["jti"])
            db.commit()
        except jwt.PyJWTError:
            pass
    log_audit(db, action="user.logout", entity_type="user", entity_id=user.id,
              user_id=user.id, ip_address=get_request_ip(request))
    db.commit()
    _clear_refresh_cookie(response)
    return {"detail": "Logged out"}


@router.get("/me", response_model=UserOut)
def me(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    rows = (
        db.query(Organization, OrganizationMember)
        .join(OrganizationMember, OrganizationMember.organization_id == Organization.id)
        .filter(OrganizationMember.user_id == user.id, Organization.deleted_at.is_(None))
        .all()
    )
    orgs = [{"id": str(o.id), "name": o.name, "role": m.role} for o, m in rows]
    return UserOut(id=user.id, email=user.email, full_name=user.full_name,
                   email_verified=user.email_verified, is_active=user.is_active,
                   github_id=user.github_id, organizations=orgs)


# ------------------------------------------------------- password reset/change
@router.post("/password-reset", response_model=PasswordResetResponse)
def password_reset_request(body: PasswordResetRequest, db: Session = Depends(get_db)):
    email = body.email.lower()
    user = db.query(User).filter(User.email == email).first()
    resp = PasswordResetResponse()
    if user is not None:
        raw = generate_raw_token()
        db.add(PasswordResetToken(
            user_id=user.id, token_hash=hash_token(raw),
            expires_at=utcnow() + timedelta(minutes=settings.PASSWORD_RESET_EXPIRE_MINUTES)))
        db.commit()
        send_email(email, "Reset your RiskScope password", password_reset_email_body(raw))
        log_audit(db, action="user.password_reset_requested", entity_type="user",
                  entity_id=user.id, user_id=user.id)
        db.commit()
        if settings.RISKSCOPE_DEV_EMAIL_TOKENS:
            resp.dev_reset_token = raw
    return resp


@router.post("/password-reset/confirm")
def password_reset_confirm(body: PasswordResetConfirmRequest, db: Session = Depends(get_db)):
    policy_error = validate_password_policy(body.new_password)
    if policy_error:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=policy_error)
    row = db.query(PasswordResetToken).filter(PasswordResetToken.token_hash == hash_token(body.token)).first()
    if row is None or row.used_at is not None or row.expires_at < utcnow():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired reset token")
    user = db.query(User).filter(User.id == row.user_id).first()
    if user is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired reset token")
    row.used_at = utcnow()
    user.password_hash = hash_password(body.new_password)
    RefreshTokenService(db).revoke_all_for_user(user.id)  # C-JWT-4
    log_audit(db, action="user.password_reset_completed", entity_type="user",
              entity_id=user.id, user_id=user.id)
    db.commit()
    return {"detail": "Password has been reset. Please sign in again."}


@router.post("/password-change")
def password_change(body: PasswordChangeRequest, db: Session = Depends(get_db),
                    user: User = Depends(get_current_user)):
    if not verify_password(body.current_password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Current password is incorrect")
    policy_error = validate_password_policy(body.new_password)
    if policy_error:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=policy_error)
    user.password_hash = hash_password(body.new_password)
    RefreshTokenService(db).revoke_all_for_user(user.id)  # all sessions revoked (C-JWT-4)
    log_audit(db, action="user.password_changed", entity_type="user", entity_id=user.id, user_id=user.id)
    db.commit()
    return {"detail": "Password changed. All other sessions have been revoked."}


# ------------------------------------------------------------------ sessions
@router.get("/sessions", response_model=list[SessionOut])
def list_sessions(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    rows = RefreshTokenService(db).active_sessions(user.id)
    return [SessionOut(id=r.id, family_id=r.family_id, created_at=r.created_at,
                       last_used_at=r.last_used_at, ip_address=r.ip_address,
                       expires_at=r.expires_at) for r in rows]


@router.delete("/sessions/{session_id}")
def revoke_session(session_id: uuid.UUID, db: Session = Depends(get_db),
                   user: User = Depends(get_current_user)):
    row = db.query(RefreshToken).filter(RefreshToken.id == session_id, RefreshToken.user_id == user.id).first()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found")
    RefreshTokenService(db).revoke_family(row.family_id)
    db.commit()
    return {"detail": "Session revoked"}


# ------------------------------------------------------------- GitHub OAuth
@router.get("/github")
def github_login(db: Session = Depends(get_db)):
    """Start GitHub OAuth (Authorization Code + PKCE, FR-04).

    Live verification pending: no GitHub OAuth App credentials exist in
    this environment. See backend/README.md for setup steps.
    """
    if not settings.GITHUB_CLIENT_ID or not settings.GITHUB_OAUTH_REDIRECT_URI:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                            detail="GitHub OAuth is not configured")
    state = generate_raw_token()
    verifier = generate_raw_token(48)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    db.add(OAuthState(state_hash=hash_token(state), code_verifier=verifier,
                      expires_at=utcnow() + timedelta(minutes=10)))
    db.commit()
    from urllib.parse import urlencode

    params = urlencode({
        "client_id": settings.GITHUB_CLIENT_ID,
        "redirect_uri": settings.GITHUB_OAUTH_REDIRECT_URI,
        "scope": settings.GITHUB_OAUTH_SCOPES,
        "state": state,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
        "response_type": "code",
    })
    return RedirectResponse(url=f"https://github.com/login/oauth/authorize?{params}", status_code=302)


@router.get("/github/callback")
def github_callback(code: str | None = None, state: str | None = None,
                    error: str | None = None, request: Request = None,
                    db: Session = Depends(get_db)):
    if error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                            detail="GitHub sign-in was cancelled")
    if not code or not state:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Missing code or state")
    row = db.query(OAuthState).filter(OAuthState.state_hash == hash_token(state)).first()
    if row is None or row.used_at is not None or row.expires_at < utcnow():
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or expired OAuth state")
    row.used_at = utcnow()
    db.commit()
    from app.services.ssrf import _make_client

    try:
        with _make_client("github.com") as client:
            token_resp = client.post(
                "https://github.com/login/oauth/access_token",
                data={
                    "client_id": settings.GITHUB_CLIENT_ID,
                    "client_secret": settings.GITHUB_CLIENT_SECRET,
                    "code": code,
                    "redirect_uri": settings.GITHUB_OAUTH_REDIRECT_URI,
                    "code_verifier": row.code_verifier,
                },
                headers={"Accept": "application/json"},
            )
            token_resp.raise_for_status()
            token_data = token_resp.json()
        access_token = token_data.get("access_token")
        if not access_token:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST,
                                detail="GitHub did not return an access token")
        from app.services.github_client import get_authenticated_user
        gh_user = get_authenticated_user(access_token)
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY,
                            detail=f"GitHub OAuth exchange failed: {exc}") from exc

    github_id = gh_user["id"]
    gh_login = gh_user.get("login") or ""
    # Match BY GitHub user ID — never merge by email alone (FR-04).
    account = db.query(GithubOAuthAccount).filter(GithubOAuthAccount.github_user_id == github_id).first()
    if account is not None:
        user = db.query(User).filter(User.id == account.user_id).first()
        from app.security import encrypt_value
        account.encrypted_token = encrypt_value(access_token)
        account.github_login = gh_login
        account.scope = token_data.get("scope", "")
        account.token_updated_at = utcnow()
        db.commit()
    else:
        email = (gh_user.get("email") or "").lower()
        user = None
        if email:
            # Only link to an existing email account if that account has no
            # GitHub id yet AND the user confirms via that account's login;
            # here we create a fresh account to avoid silent merging.
            pass
        if user is None:
            user = User(
                email=email or f"github-{github_id}@riskscope.local",
                password_hash=None,
                full_name=gh_user.get("name") or gh_login,
                email_verified=True,  # GitHub verified the email ownership
                is_active=True,
                github_id=github_id,
            )
            db.add(user)
            db.flush()
            new_org_for_user(db, user, f"{user.full_name}'s organization")
        from app.security import encrypt_value
        db.add(GithubOAuthAccount(
            user_id=user.id, github_user_id=github_id, github_login=gh_login,
            encrypted_token=encrypt_value(access_token),
            scope=token_data.get("scope", ""), token_updated_at=utcnow()))
        db.commit()
    if user is None or not user.is_active:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Account is deactivated")
    user.last_login_at = utcnow()
    access, refresh = _issue_session(db, user, get_request_ip(request))
    log_audit(db, action="auth.github_login", entity_type="user", entity_id=user.id,
              user_id=user.id, ip_address=get_request_ip(request))
    db.commit()
    resp = RedirectResponse(url=f"{settings.FRONTEND_URL}/auth/github/success", status_code=302)
    _set_refresh_cookie(resp, refresh)
    resp.headers["X-Access-Token"] = access  # SPA reads it once, then keeps it in memory
    return resp
