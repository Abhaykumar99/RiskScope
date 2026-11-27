"""Auth tests — SRS FR-01–FR-07, THREAT_MODEL §5.9."""

import uuid
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from app.db import SessionLocal
from app.models.auth import EmailVerificationToken, PasswordResetToken
from app.security import utcnow
from tests.conftest import _unique_email, auth_headers


def _register(client, email=None, password="Str0ng!Pass"):
    email = email or _unique_email()
    r = client.post("/api/v1/auth/register",
                    json={"email": email, "password": password, "full_name": "Tester"})
    return r, email


def test_register_weak_password_rejected(client):
    r, _ = _register(client, password="weak")
    assert r.status_code == 422


def test_register_password_policy_each_rule(client):
    for bad in ["short1!Aa", "alllowercase1!", "ALLUPPERCASE1!", "NoDigitsHere!", "NoSpecial123"]:
        r, _ = _register(client, password=bad)
        assert r.status_code == 422, bad


def test_register_then_login_blocked_until_verified(client):
    r, email = _register(client)
    assert r.status_code == 201
    assert r.json()["dev_verification_token"]
    r = client.post("/api/v1/auth/login", json={"email": email, "password": "Str0ng!Pass"})
    assert r.status_code == 403
    assert "not verified" in r.json()["detail"].lower()


def test_verify_email_flow_and_login(client):
    r, email = _register(client)
    token = r.json()["dev_verification_token"]
    r = client.post("/api/v1/auth/verify-email", json={"token": token})
    assert r.status_code == 200
    # Single-use: second use fails.
    r = client.post("/api/v1/auth/verify-email", json={"token": token})
    assert r.status_code == 400
    r = client.post("/api/v1/auth/login", json={"email": email, "password": "Str0ng!Pass"})
    assert r.status_code == 200
    assert r.json()["access_token"]
    # Refresh cookie was set.
    assert "riskscope_refresh" in r.cookies


def test_verify_expired_token_rejected(client):
    r, email = _register(client)
    token = r.json()["dev_verification_token"]
    db = SessionLocal()
    try:
        from app.security import hash_token
        row = db.query(EmailVerificationToken).filter(
            EmailVerificationToken.token_hash == hash_token(token)).first()
        row.expires_at = utcnow() - timedelta(seconds=1)
        db.commit()
    finally:
        db.close()
    r = client.post("/api/v1/auth/verify-email", json={"token": token})
    assert r.status_code == 400


def test_login_wrong_password_generic_error(client, authed_user):
    r = client.post("/api/v1/auth/login",
                    json={"email": authed_user["email"], "password": "Wr0ng!Pass"})
    assert r.status_code == 401
    assert r.json()["detail"] == "Invalid email or password"


def test_login_nonexistent_email_same_generic_error(client):
    r = client.post("/api/v1/auth/login",
                    json={"email": _unique_email("ghost"), "password": "Wr0ng!Pass"})
    assert r.status_code == 401
    assert r.json()["detail"] == "Invalid email or password"


def test_lockout_after_five_failures(client):
    email = _unique_email("lock")
    for _ in range(5):
        r = client.post("/api/v1/auth/login", json={"email": email, "password": "Wr0ng!Pass"})
        assert r.status_code == 401
    r = client.post("/api/v1/auth/login", json={"email": email, "password": "Wr0ng!Pass"})
    assert r.status_code == 429
    assert "too many" in r.json()["detail"].lower()


def test_lockout_applies_to_nonexistent_email_too(client):
    email = _unique_email("ghostlock")
    for _ in range(6):
        client.post("/api/v1/auth/login", json={"email": email, "password": "Wr0ng!Pass"})
    r = client.post("/api/v1/auth/login", json={"email": email, "password": "Wr0ng!Pass"})
    assert r.status_code == 429


def test_refresh_rotation_and_reuse_revokes_family(client, authed_user):
    c = TestClient(__import__("app.main", fromlist=["app"]).app)
    # Log in on a fresh client so we own its cookie jar.
    r = c.post("/api/v1/auth/login",
               json={"email": authed_user["email"], "password": authed_user["password"]})
    assert r.status_code == 200
    old_cookie = r.cookies.get("riskscope_refresh")
    assert old_cookie
    r = c.post("/api/v1/auth/refresh")
    assert r.status_code == 200, r.text
    assert r.json()["access_token"]
    new_cookie = r.cookies.get("riskscope_refresh")
    assert new_cookie and new_cookie != old_cookie
    # Reuse of the rotated (old) refresh token -> 401 + whole family revoked.
    c.cookies.set("riskscope_refresh", old_cookie)
    r = c.post("/api/v1/auth/refresh")
    assert r.status_code == 401
    # The new token is now dead too (family revoked).
    c.cookies.set("riskscope_refresh", new_cookie)
    r = c.post("/api/v1/auth/refresh")
    assert r.status_code == 401


def test_logout_revokes_refresh(client, authed_user):
    c = TestClient(__import__("app.main", fromlist=["app"]).app)
    r = c.post("/api/v1/auth/login",
               json={"email": authed_user["email"], "password": authed_user["password"]})
    assert r.status_code == 200
    token = r.json()["access_token"]
    r = c.post("/api/v1/auth/logout", headers=auth_headers(token))
    assert r.status_code == 200
    r = c.post("/api/v1/auth/refresh")
    assert r.status_code == 401


def test_sessions_list_and_revoke(client, authed_user):
    r = client.get("/api/v1/auth/sessions", headers=authed_user["headers"])
    assert r.status_code == 200
    assert len(r.json()) >= 1
    session_id = r.json()[0]["id"]
    r = client.delete(f"/api/v1/auth/sessions/{session_id}", headers=authed_user["headers"])
    assert r.status_code == 200
    # Revoking a session also revokes its paired access token (by design),
    # so sign in again and confirm the session is gone from the list.
    r = client.post("/api/v1/auth/login",
                    json={"email": authed_user["email"], "password": authed_user["password"]})
    assert r.status_code == 200
    fresh = {"Authorization": f"Bearer {r.json()['access_token']}"}
    r = client.get("/api/v1/auth/sessions", headers=fresh)
    assert r.status_code == 200
    assert all(s["id"] != session_id for s in r.json())


def test_password_reset_flow_single_use(client, authed_user):
    email = authed_user["email"]
    r = client.post("/api/v1/auth/password-reset", json={"email": email})
    assert r.status_code == 200
    token = r.json()["dev_reset_token"]
    assert token
    r = client.post("/api/v1/auth/password-reset/confirm",
                    json={"token": token, "new_password": "NewStr0ng!Pass"})
    assert r.status_code == 200
    # Single-use: second confirm fails.
    r = client.post("/api/v1/auth/password-reset/confirm",
                    json={"token": token, "new_password": "NewStr0ng!Pass"})
    assert r.status_code == 400
    # New password works.
    r = client.post("/api/v1/auth/login", json={"email": email, "password": "NewStr0ng!Pass"})
    assert r.status_code == 200


def test_password_reset_expired_token(client, authed_user):
    r = client.post("/api/v1/auth/password-reset", json={"email": authed_user["email"]})
    token = r.json()["dev_reset_token"]
    db = SessionLocal()
    try:
        from app.security import hash_token
        row = db.query(PasswordResetToken).filter(
            PasswordResetToken.token_hash == hash_token(token)).first()
        row.expires_at = utcnow() - timedelta(seconds=1)
        db.commit()
    finally:
        db.close()
    r = client.post("/api/v1/auth/password-reset/confirm",
                    json={"token": token, "new_password": "NewStr0ng!Pass"})
    assert r.status_code == 400


def test_password_change_revokes_all_sessions(client, authed_user):
    c2 = TestClient(__import__("app.main", fromlist=["app"]).app)
    r = c2.post("/api/v1/auth/login",
                json={"email": authed_user["email"], "password": authed_user["password"]})
    assert r.status_code == 200
    r = client.post("/api/v1/auth/password-change",
                    json={"current_password": authed_user["password"],
                          "new_password": "Changed!Pass1"},
                    headers=authed_user["headers"])
    assert r.status_code == 200
    # The other client's refresh token is now dead.
    r = c2.post("/api/v1/auth/refresh")
    assert r.status_code == 401


def test_me_requires_auth(client):
    r = client.get("/api/v1/auth/me")
    assert r.status_code == 401
