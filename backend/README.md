# RiskScope Backend — Phase 1 (Auth + Ingest + Database + Celery skeleton)

FastAPI + SQLAlchemy 2 + PostgreSQL 16 + Celery + Redis. Phase 1 covers
SRS FR-01–FR-14 (auth, GitHub OAuth flow, repo intake, ingest) and creates
all 14 DATABASE.md tables. **No scanner runs in Phase 1** (no Semgrep /
Gitleaks / OSV, no findings, no correlation/scoring, no reports) — those
are Phase 2+.

## Layout

```
backend/
├── app/
│   ├── main.py            # App factory, security headers, /health, routers
│   ├── config.py          # Settings from env vars only (pydantic-settings)
│   ├── db.py              # SQLAlchemy engine / session factory
│   ├── security.py        # Argon2id, JWT (HS256), Fernet, token hashing
│   ├── deps.py            # current-user + org RBAC dependencies
│   ├── celery_app.py      # Celery app (queues: scans / reports / maintenance)
│   ├── tasks.py           # ingest_scan + cleanup_workspaces tasks
│   ├── models/            # all tables (see Schema below)
│   ├── schemas/           # Pydantic request/response models
│   ├── routers/           # auth, organizations, repositories, scans,
│   │                      # github, findings (read-only stubs), reports (501)
│   └── services/          # audit, email, tokens, ssrf, github_client,
│                          # archive (ZIP validation), ingest (clone/extract)
├── alembic/               # migrations (initial: all tables)
├── tests/                 # pytest suite (Postgres, eager Celery)
└── requirements.txt / requirements-dev.txt
```

## Quick start (local dev, this VM)

```bash
python3 -m venv ~/workspace/.venv-vulnscope
~/workspace/.venv-vulnscope/bin/pip install -r requirements.txt -r requirements-dev.txt

# PostgreSQL 16 must be running; create the role/db once:
#   su postgres -c "psql -c \"CREATE ROLE riskscope LOGIN PASSWORD '<random>';\""
#   su postgres -c "psql -c 'CREATE DATABASE riskscope OWNER riskscope;'"

cp .env.example .env   # if present; otherwise create .env (see below)
~/workspace/.venv-vulnscope/bin/alembic upgrade head
~/workspace/.venv-vulnscope/bin/uvicorn app.main:app --reload --port 8000

# Worker (production path; tests use eager mode instead):
~/workspace/.venv-vulnscope/bin/celery -A app.celery_app worker -Q scans -l info
```

`.env` (never committed — it is gitignored). Generate keys with:

```bash
python3 -c "import secrets; print('SECRET_KEY=' + secrets.token_urlsafe(48))"
python3 -c "from cryptography.fernet import Fernet; print('FERNET_KEY=' + Fernet.generate_key().decode())"
```

| Variable | Purpose / default |
|---|---|
| `DATABASE_URL` | PostgreSQL DSN, e.g. `postgresql+psycopg://riskscope:<pass>@localhost:5432/riskscope` |
| `REDIS_URL` | `redis://localhost:6379/0` |
| `SECRET_KEY` | JWT signing key (min 32 random bytes). If unset, an ephemeral key is generated at startup and a warning logged — tokens die on restart. |
| `FERNET_KEY` | Encrypts GitHub OAuth tokens at rest. Same ephemeral fallback + warning. |
| `CELERY_TASK_ALWAYS_EAGER` | `true` in tests; `false` in production (real Redis broker). |
| `RISKSCOPE_DEV_EMAIL_TOKENS` | **Dev only, default `false`.** When `true`, register/password-reset responses include the token so flows can be tested without SMTP. Never enable in production. |
| `SMTP_HOST/PORT/USER/PASSWORD/FROM` | Optional. Without SMTP, emails are not sent and the log says `EMAIL NOT SENT — no SMTP configured`. |
| `GITHUB_CLIENT_ID / GITHUB_CLIENT_SECRET / GITHUB_OAUTH_REDIRECT_URI` | GitHub OAuth App (see below). |
| `MAX_UPLOAD_MB=200` `MAX_CLONE_MB=500` `MAX_EXTRACTED_MB=500` `MAX_ZIP_ENTRIES=10000` `MAX_COMPRESSION_RATIO=100` `MAX_CONCURRENT_SCANS_PER_USER=2` | Ingest limits (SRS D-02/D-03 proposals, env-configurable). |
| `DATA_DIR` | Uploads + per-scan workspaces (default `backend/data`). |

## API (base `/api/v1`; OpenAPI at `/api/docs`)

Auth: `POST /auth/register`, `POST /auth/verify-email`, `POST /auth/login`
(generic error for bad credentials; 5 failures / 15 min → 429 lockout),
`POST /auth/refresh`, `POST /auth/logout`, `GET /auth/me`,
`POST /auth/password-reset` + `/password-reset/confirm`,
`POST /auth/password-change`, `GET /auth/sessions`,
`DELETE /auth/sessions/{id}`, `GET /auth/github`, `GET /auth/github/callback`.

Orgs/repos/scans: `GET/POST /organizations`, `GET /organizations/{id}/members`,
`PATCH /organizations/{id}/members/{user_id}` (admin), `GET /organizations/{id}/audit-log` (admin),
`GET/POST /organizations/{id}/repositories` (JSON URL or multipart ZIP),
`GET/PATCH/DELETE /repositories/{id}`,
`GET/POST /repositories/{id}/scans`, `GET /scans/{id}`, `GET /scans/{id}/status`,
`POST /scans/{id}/cancel`, `DELETE /scans/{id}`, `GET /scans/{id}/findings`
(empty in Phase 1), `GET /github/repos` (OAuth repo picker).

Access token: `Authorization: Bearer <token>` (15 min). Refresh token:
HttpOnly, Secure (production), SameSite=Lax cookie, 7 days, rotated on
every use; reuse of a rotated token revokes the whole family.

## Key decisions

- **Scan terminal state after ingest: `partial`.** After a successful
  ingest the scan is set to `partial` with
  `error_message = "Ingest complete; scanners not yet implemented (Phase 2)"`
  and `scanner_versions = {"ingest": "1.0.0", "semgrep": "pending-phase-2",
  "gitleaks": "pending-phase-2", "osv": "pending-phase-2"}`. `completed`
  is reserved for scans whose scanners actually ran (FR-19: never report
  "complete" while an engine is pending, never silently report zero
  findings). The UI should label this state
  "Ingest complete — awaiting scanners (Phase 2)".
- **Findings tables exist but stay empty.** All 14 DATABASE.md tables are
  created; findings/evidences/dependencies/secrets/reachability/risk_scores/
  reports get no rows in Phase 1. Findings/report endpoints return empty
  results or 501 — nothing is fabricated.
- **Schema additions beyond DATABASE.md §3** (all documented in the model
  files): auth-support tables `refresh_tokens`, `revoked_access_tokens`,
  `email_verification_tokens`, `password_reset_tokens`, `login_attempts`,
  `github_oauth_accounts`, `oauth_states`; `users.email_verified`,
  `users.email_verified_at`, `users.github_id`, `users.password_hash`
  nullable (GitHub-only accounts); `repositories.upload_path`,
  `upload_filename`, `package_subdir`; `scans.commit_sha`,
  `archive_checksum`, `source_filename` (the immutable FR-12 record).
- **SSRF:** allow-list `github.com`, `www.github.com`, `api.github.com`,
  `codeload.github.com` only; https only; DNS resolved and checked against
  RFC 1918 / loopback / link-local (incl. `169.254.169.254`) / CGNAT /
  multicast / reserved ranges; redirects re-validated hop by hop (max 5).
  Outbound HTTP uses the system CA store and honours `HTTPS_PROXY`, with
  its own `NO_PROXY` handling (httpx chokes on bare-`::1` entries).
- **ZIP:** validated before any extraction — absolute paths, `..`
  traversal, symlinks, per-entry ratio > 100:1, > 10,000 entries, extracted
  size > limit all rejected; extraction streams with a running byte counter.
- **Never execute repo code (C-01/C-MAL):** `git clone --depth 1` runs with
  `GIT_CONFIG_NOSYSTEM=1` and `-c core.hooksPath=/dev/null`; no install,
  build, test, or hook step is ever run; manifests are read as data only.
  Workspaces are per-scan, `0700`, randomly named by scan UUID, and deleted
  after ingest even on failure; uploads are deleted after ingest (C-07).
- **Audit actions implemented in Phase 1:** `user.register`,
  `user.login`, `user.login_failed`, `user.logout`,
  `user.email_verified`, `user.password_reset_requested`,
  `user.password_reset_completed`, `user.password_changed`,
  `auth.github_login`, `organization.created`, `member.role_changed`,
  `repository.created`, `repository.deleted`, `scan.created`,
  `scan.started`, `scan.completed`, `scan.failed`, `scan.cancelled`.
  Not yet: finding triage, score overrides, report downloads, API keys
  (no such events exist in Phase 1).

## GitHub OAuth setup (live verification pending)

1. GitHub → Settings → Developer settings → OAuth Apps → New OAuth App.
   Homepage URL: your frontend URL; Authorization callback URL: the value
   of `GITHUB_OAUTH_REDIRECT_URI`, e.g.
   `http://localhost:8000/api/v1/auth/github/callback`.
2. Set `GITHUB_CLIENT_ID`, `GITHUB_CLIENT_SECRET`,
   `GITHUB_OAUTH_REDIRECT_URI` in `.env` (or the Compose env file).
3. Flow: `GET /api/v1/auth/github` → GitHub authorize (PKCE S256) →
   `GET /api/v1/auth/github/callback` exchanges the code, fetches the
   GitHub user id, matches/creates the account **by GitHub user id**
   (never merges by email alone), stores the token Fernet-encrypted,
   and issues a session. `GET /api/v1/github/repos` lists the repos the
   linked account can access (FR-09 picker).
4. **Not verified live in this environment:** no GitHub OAuth App
   credentials exist here. Per the user's 2026-11-26 decision, live OAuth
   verification is BYPASSED (not verified, not failed) and does not block
   any phase; the demo path is email/password login + public repo / ZIP.

## Tests

```bash
~/workspace/.venv-vulnscope/bin/python -m pytest tests/ -q
```

PostgreSQL test DBs (`vulnscope_test`, `vulnscope_test_alembic`) are used;
Celery runs eager (`CELERY_TASK_ALWAYS_EAGER=true`) and the broker used in
tests is **eager/in-process, not Redis** — the production path is still
Redis-configured (`REDIS_URL`). `/health` reports redis honestly
(`"unavailable"` when unreachable). Live GitHub is used only in the
manual smoke check below, never as a required test dependency (the suite
mocks the GitHub API / clone boundaries).
