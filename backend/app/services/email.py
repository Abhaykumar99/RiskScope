"""Email sending (FR-01, FR-07).

If no SMTP is configured, nothing is sent and a clear warning is logged:
"EMAIL NOT SENT — no SMTP configured". No token or password value is ever
logged. When RISKSCOPE_DEV_EMAIL_TOKENS=true (dev only, default false),
callers may return the token in the API response for local testing.
"""

from __future__ import annotations

import logging
import smtplib
from email.message import EmailMessage

from app.config import settings

logger = logging.getLogger(__name__)


def smtp_configured() -> bool:
    return bool(settings.SMTP_HOST and settings.SMTP_USER)


def send_email(to: str, subject: str, body: str) -> bool:
    """Send an email. Returns True if sent, False if SMTP is not configured.

    The body must never contain a password; verification/reset links contain
    a single-use token, which is expected (the token itself is not logged).
    """
    if not smtp_configured():
        logger.warning("EMAIL NOT SENT — no SMTP configured (to=%s, subject=%s)", to, subject)
        return False
    msg = EmailMessage()
    msg["From"] = settings.SMTP_FROM
    msg["To"] = to
    msg["Subject"] = subject
    msg.set_content(body)
    try:
        if settings.SMTP_USE_TLS:
            server = smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT, timeout=10)
            server.starttls()
        else:
            server = smtplib.SMTP(settings.SMTP_HOST, settings.SMTP_PORT, timeout=10)
        if settings.SMTP_USER:
            server.login(settings.SMTP_USER, settings.SMTP_PASSWORD or "")
        server.send_message(msg)
        server.quit()
        return True
    except Exception:
        logger.exception("Failed to send email to %s", to)
        return False


def verification_email_body(token: str) -> str:
    return (
        "Welcome to RiskScope.\n\n"
        "Please verify your email address by visiting:\n"
        f"{settings.FRONTEND_URL}/verify-email?token={token}\n\n"
        "This link expires in 24 hours and can only be used once.\n"
    )


def password_reset_email_body(token: str) -> str:
    return (
        "You requested a RiskScope password reset.\n\n"
        "Reset your password here:\n"
        f"{settings.FRONTEND_URL}/reset-password?token={token}\n\n"
        "This link expires in 1 hour and can only be used once. "
        "If you did not request this, ignore this email.\n"
    )
