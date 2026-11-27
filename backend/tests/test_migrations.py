"""Migration test — DATABASE.md §8: `alembic upgrade head` applies cleanly
on a FRESH Postgres DB and the schema matches the spec (table list check).

Uses a dedicated database (vulnscope_test_alembic) dropped/recreated via
psql as the postgres superuser, so the test DB for the other suites is
untouched.
"""

import os
from pathlib import Path
import subprocess

import pytest
from sqlalchemy import create_engine, inspect

BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Alembic test DB uses the same riskscope role/password as the app DB
# (read from backend/.env) — never hardcoded.
def _alembic_db_url() -> str:
    dotenv = os.path.join(BACKEND_DIR, ".env")
    for line in open(dotenv):
        if line.startswith("DATABASE_URL="):
            app_url = line.strip().split("=", 1)[1]
            return app_url.rsplit("/", 1)[0] + "/vulnscope_test_alembic"
    return "postgresql+psycopg://postgres@localhost:5432/vulnscope_test_alembic"


ALEMBIC_DB_URL = _alembic_db_url()

# All 14 DATABASE.md §3 tables (must exist) + 7 Phase-1 auth-support tables.
SPEC_TABLES = {
    "organizations", "users", "organization_members", "repositories", "scans",
    "findings", "evidences", "dependencies", "secrets", "reachability",
    "risk_scores", "reports", "audit_logs", "api_keys",
}
SUPPORT_TABLES = {
    "refresh_tokens", "revoked_access_tokens", "email_verification_tokens",
    "password_reset_tokens", "login_attempts", "github_oauth_accounts",
    "oauth_states",
}


def _psql(sql: str, db: str | None = None):
    cmd = ["su", "postgres", "-c", f"psql {'-d ' + db if db else ''} -c \"{sql}\""]
    subprocess.run(cmd, check=True, capture_output=True, text=True)


def test_alembic_upgrade_head_on_fresh_db():
    _psql("DROP DATABASE IF EXISTS vulnscope_test_alembic;")
    _psql("CREATE DATABASE vulnscope_test_alembic;")
    _psql("ALTER DATABASE vulnscope_test_alembic OWNER TO vulnscope;")
    _psql("GRANT ALL ON SCHEMA public TO vulnscope;", db="vulnscope_test_alembic")
    env = dict(os.environ)
    env["ALEMBIC_DATABASE_URL"] = ALEMBIC_DB_URL
    alembic_bin = str(Path.home() / "workspace" / ".venv-vulnscope" / "bin" / "alembic")
    proc = subprocess.run(
        [alembic_bin, "upgrade", "head"],
        cwd=BACKEND_DIR, env=env, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr

    engine = create_engine(ALEMBIC_DB_URL)
    try:
        tables = set(inspect(engine).get_table_names())
    finally:
        engine.dispose()
    missing_spec = SPEC_TABLES - tables
    assert not missing_spec, f"missing spec tables: {missing_spec}"
    missing_support = SUPPORT_TABLES - tables
    assert not missing_support, f"missing auth-support tables: {missing_support}"
    # Idempotency: a second upgrade is a no-op.
    proc = subprocess.run(
        [alembic_bin, "upgrade", "head"],
        cwd=BACKEND_DIR, env=env, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    # Downgrade + re-upgrade round-trips (dev use, DATABASE.md §8.3).
    proc = subprocess.run(
        [alembic_bin, "downgrade", "base"],
        cwd=BACKEND_DIR, env=env, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    engine = create_engine(ALEMBIC_DB_URL)
    try:
        tables = set(inspect(engine).get_table_names())
    finally:
        engine.dispose()
    assert not (SPEC_TABLES & tables), "downgrade did not remove spec tables"
    proc = subprocess.run(
        [alembic_bin, "upgrade", "head"],
        cwd=BACKEND_DIR, env=env, capture_output=True, text=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
