"""Pytest config for RiskScope backend Phase 1.

Environment (set BEFORE the app is imported):
- DATABASE_URL -> the Postgres test DB (vulnscope_test)
- CELERY_TASK_ALWAYS_EAGER=true -> ingest runs inline, no worker needed
- RISKSCOPE_DEV_EMAIL_TOKENS=true -> verification/reset tokens come back
  in API responses so auth flows can be tested without SMTP
- DATA_DIR -> a temp dir per test session (workspaces/uploads live there)
"""

import os

# Test DB credentials come from backend/.env (same riskscope role/password
# as the app DB, different database name) — never hardcoded here.
def _test_db_url() -> str:
    env_url = os.environ.get("TEST_DATABASE_URL")
    if env_url:
        return env_url
    dotenv = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env")
    if os.path.exists(dotenv):
        for line in open(dotenv):
            if line.startswith("DATABASE_URL="):
                app_url = line.strip().split("=", 1)[1]
                # postgresql+psycopg://riskscope:<pass>@localhost:5432/riskscope
                base = app_url.rsplit("/", 1)[0]
                return base + "/vulnscope_test"
    return "postgresql+psycopg://postgres@localhost:5432/vulnscope_test"


os.environ["DATABASE_URL"] = _test_db_url()
os.environ["CELERY_TASK_ALWAYS_EAGER"] = "true"
os.environ["RISKSCOPE_DEV_EMAIL_TOKENS"] = "true"
os.environ["ENVIRONMENT"] = "test"

import uuid  # noqa: E402

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import text  # noqa: E402

from app.celery_app import celery_app  # noqa: E402
from app.config import settings  # noqa: E402
from app.db import Base, engine  # noqa: E402
from app.main import app  # noqa: E402
from app.models import *  # noqa: E402,F401,F403

celery_app.conf.task_always_eager = True

TABLES = [
    "api_keys", "audit_logs", "dependencies", "email_verification_tokens",
    "evidences", "findings", "github_oauth_accounts", "login_attempts",
    "oauth_states", "organization_members", "organizations",
    "password_reset_tokens", "reachability", "refresh_tokens",
    "repositories", "reports", "revoked_access_tokens", "risk_scores",
    "scans", "secrets", "users",
]


@pytest.fixture(scope="session", autouse=True)
def _create_schema(tmp_path_factory):
    settings.DATA_DIR = tmp_path_factory.mktemp("riskscope-data")
    settings.DATA_DIR.mkdir(parents=True, exist_ok=True)
    Base.metadata.drop_all(bind=engine)
    Base.metadata.create_all(bind=engine)
    yield
    Base.metadata.drop_all(bind=engine)


@pytest.fixture(autouse=True)
def _clean_tables():
    yield
    with engine.begin() as conn:
        for table in TABLES:
            conn.execute(text(f'TRUNCATE TABLE "{table}" CASCADE'))


@pytest.fixture()
def client():
    return TestClient(app)


def _unique_email(prefix="user"):
    return f"{prefix}-{uuid.uuid4().hex[:8]}@example.com"


@pytest.fixture()
def authed_user(client):
    """Register + verify + login one user. Returns dict with token/org/user."""
    email = _unique_email()
    password = "Str0ng!Pass"
    r = client.post("/api/v1/auth/register",
                    json={"email": email, "password": password, "full_name": "Test User"})
    assert r.status_code == 201, r.text
    token = r.json()["dev_verification_token"]
    assert token, "dev verification token missing (RISKSCOPE_DEV_EMAIL_TOKENS?)"
    r = client.post("/api/v1/auth/verify-email", json={"token": token})
    assert r.status_code == 200, r.text
    r = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200, r.text
    body = r.json()
    org_id = body["organizations"][0]["organization_id"]
    return {
        "client": client,
        "email": email,
        "password": password,
        "token": body["access_token"],
        "user_id": body["user_id"],
        "org_id": org_id,
        "headers": {"Authorization": f"Bearer {body['access_token']}"},
    }


def auth_headers(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}
