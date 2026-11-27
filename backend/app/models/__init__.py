"""Importing this package registers every model with Base.metadata."""

from app.models.auth import (
    EmailVerificationToken,
    GithubOAuthAccount,
    LoginAttempt,
    OAuthState,
    Organization,
    OrganizationMember,
    PasswordResetToken,
    RefreshToken,
    RevokedAccessToken,
    User,
)
from app.models.findings import (
    Dependency,
    Evidence,
    Finding,
    Reachability,
    Report,
    RiskScore,
    Secret,
)
from app.models.misc import ApiKey, AuditLog
from app.models.repos import Repository, Scan

__all__ = [
    "ApiKey",
    "AuditLog",
    "Dependency",
    "EmailVerificationToken",
    "Evidence",
    "Finding",
    "GithubOAuthAccount",
    "LoginAttempt",
    "OAuthState",
    "Organization",
    "OrganizationMember",
    "PasswordResetToken",
    "Reachability",
    "RefreshToken",
    "Report",
    "Repository",
    "RevokedAccessToken",
    "RiskScore",
    "Scan",
    "Secret",
    "User",
]
