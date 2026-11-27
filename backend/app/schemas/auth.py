"""Pydantic schemas for auth endpoints (SRS §3.1, §6.2)."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, EmailStr, Field


class RegisterRequest(BaseModel):
    email: EmailStr
    password: str = Field(min_length=10, max_length=128)
    full_name: str = Field(min_length=1, max_length=200)


class RegisterResponse(BaseModel):
    user_id: uuid.UUID
    email: str
    # Returned ONLY when RISKSCOPE_DEV_EMAIL_TOKENS=true (dev-only).
    dev_verification_token: str | None = None
    message: str = "If this email is registered, a verification link has been sent."


class LoginRequest(BaseModel):
    email: EmailStr
    password: str


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int = 900
    user_id: uuid.UUID
    email: str
    organizations: list[dict] = []


class VerifyEmailRequest(BaseModel):
    token: str


class ResendVerificationRequest(BaseModel):
    email: EmailStr


class PasswordResetRequest(BaseModel):
    email: EmailStr


class PasswordResetResponse(BaseModel):
    message: str = "If this email is registered, a password-reset link has been sent."
    dev_reset_token: str | None = None


class PasswordResetConfirmRequest(BaseModel):
    token: str
    new_password: str = Field(min_length=10, max_length=128)


class PasswordChangeRequest(BaseModel):
    current_password: str
    new_password: str = Field(min_length=10, max_length=128)


class SessionOut(BaseModel):
    id: uuid.UUID
    family_id: uuid.UUID
    created_at: datetime
    last_used_at: datetime | None
    ip_address: str | None
    expires_at: datetime


class UserOut(BaseModel):
    id: uuid.UUID
    email: str
    full_name: str
    email_verified: bool
    is_active: bool
    github_id: int | None = None
    organizations: list[dict] = []
