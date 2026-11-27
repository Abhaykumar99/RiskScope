# RiskScope — Phase 1 Report: Auth + Ingest + Database + Docker Skeleton

**Date:** 2026-11-26 (night, marathon run — submission 2026-11-27)
**Coordinator verification:** this report records what the Phase 1 workers built
**and what the coordinator re-ran live on this VM** (see §3). Nothing in it is
claimed on the strength of a worker's report alone.

## 1. What was built

- **Backend** (`backend/`, ~4,600 lines, FastAPI): all 14 `DATABASE.md` tables
  plus 7 documented auth-support tables via one Alembic migration
  (`2f3aeb74652c`); Argon2id passwords; JWT access 15 min + rotating refresh
  7 days (HttpOnly cookie); email verification (24 h hashed token) +
  password reset (1 h); lockout 5 failures / 15 min; GitHub OAuth PKCE
  (match by GitHub user ID, Fernet-encrypted token); intake SSRF allow-list
  (github.com / api.github.com / codeload.github.com only) + post-DNS IP
  check; ZIP validation (ratio > 100:1, > 10,000 entries, traversal/symlink
  rejected); clone with `core.hooksPath=/dev/null`; never executes repo code;
  exact FR-11 message; dedup of queued/running scans; concurrent limit 2;
  workspaces deleted after ingest.
- **Frontend** (`frontend/`, React 18.3.1 + TS 5.7.3 + Vite 5.4.19 +
  Tailwind 3.4.17): token in memory only, refresh via HttpOnly cookie,
  register/login/verify/reset, submit repo (URL/ZIP/private-picker honest
  empty state), scan list + detail (polls 5 s, honest "findings arrive in
  Phase 2" banner).
- **Infra:** `docker-compose.yml` (7 services api/worker/beat/frontend/db/
  redis/nginx), `docker-compose.override.yml` (dev ports), `.env.example`
  (121 lines, 32 vars), `backend/Dockerfile`, `backend/docker-entrypoint.sh`
  (alembic upgrade head), `frontend/Dockerfile`, `frontend/nginx.conf`,
  `docker/nginx.conf`.

## 2. Decisions adopted (pending confirmation by Abhay, by 2026-12-03)

Recorded in `docs/SRS.md` §Decision table and `docs/ROADMAP.md` §11:

- **D-01 — ADOPTED-PENDING-CONFIRMATION:** JWT access 15 min, refresh 7 days
  (rotating). Implemented in `backend/app/config.py`.
- **D-02 — ADOPTED-PENDING-CONFIRMATION:** ZIP 200 MB / clone 500 MB.
  Implemented in `backend/app/config.py` (`MAX_UPLOAD_MB=200`,
  `MAX_CLONE_MB=500`).
- **SCAN_TIMEOUT discrepancy (recorded, resolved):** SRS FR-20 proposes
  30 min = 1800 s per scan; ARCHITECTURE §6.3 says 600 s. **Adopted: 1800 s**
  as the per-scan timeout (`SCAN_TIMEOUT_SECONDS=1800` in config and
  compose); per-scanner timeouts in Phase 2 use 600 s each inside that
  1800 s budget. The ARCHITECTURE §6.3 "600" is a per-scanner value, not
  the per-scan value — noted here so the two numbers are not confused.

## 3. Coordinator verification (re-run live on this VM, 2026-11-26 ~18:20 IST)

Environment: Python 3.12.3, Node v24.22.1, npm 10.9.4, PostgreSQL 16
cluster `main` online on 5432, Redis 7.0.15 running (`redis-cli ping` →
PONG), venv `~/workspace/.venv-vulnscope`, real Postgres DBs
`riskscope` / `vulnscope_test`.

### 3.1 Backend tests — PASS

```
cd ~/workspace/vulnscope/backend
~/workspace/.venv-vulnscope/bin/python -m pytest tests/ -q
→ 45 passed in 19.86s (auth 16, intake 15, ingest integration 13, migrations 1)
```

### 3.2 Frontend build / tests / lint — PASS

```
cd ~/workspace/vulnscope/frontend
npm run build   → PASS (tsc + vite build, 3.87s)
npm test        → 31 passed / 31 (3 files), 5.12s
npx eslint .    → 0 errors, 4 warnings
```

### 3.3 Live E2E on http://127.0.0.1:8001 (uvicorn, real Postgres, eager Celery, dev email tokens)

```
CELERY_TASK_ALWAYS_EAGER=true RISKSCOPE_DEV_EMAIL_TOKENS=true \
  ~/workspace/.venv-vulnscope/bin/uvicorn app.main:app --port 8001
```

| Step | Result |
|---|---|
| `GET /health` | `{"status":"ok","api":"ok","db":"ok","redis":"ok"}` |
| Register → verify → login | 201 → 200 "Email verified" → 200 with access token + org id |
| `GET /auth/me` unauthenticated | 401 |
| `GET /auth/me` authenticated | 200, correct user |
| Create repo `https://github.com/octocat/Hello-World` | 201 (live GitHub API public-check passed) |
| Scan Hello-World | `failed`, error exactly `No package.json found — only Node.js/React projects are supported in v1.0`, commit SHA `7fd1a60b01f91b314f59955a4e4d4e80d8edf11d` recorded |
| ZIP upload (package.json at archive root) + scan | `partial`, error exactly `Ingest complete; scanners not yet implemented (Phase 2)`, archive SHA-256 recorded |
| `GET /scans/{id}/findings` | `{"total": 0, ...}` — empty, never fabricated |
| Workspace cleanup | `backend/data/workspaces/` empty after both scans |

### 3.4 Frontend preview — PASS

```
npm run preview -- --port 4173
GET / → 200, GET /login → 200
```
(Note: `vite preview` binds `localhost` → `::1` on this VM, so
`http://127.0.0.1:4173/` is refused while `http://localhost:4173/` is 200.
That is a bind-address quirk of the preview server, not a product bug.)

### 3.5 Endpoint cross-check against live `/openapi.json` — PASS

All frontend-assumed endpoints exist: `/auth/verify-email`,
`/auth/password-reset`, `/auth/password-reset/confirm`,
`/auth/password-change`, `/auth/sessions`, `/github/repos`.
`GET /scans` (global list) does **not** exist — the frontend already
handles this: `listAllScans()` falls back to per-repository lists on 404.
No fix needed in Phase 1; a real `GET /scans` is a Phase 4 nice-to-have.

### 3.6 Infra cross-checks — PASS with notes

- `backend/alembic.ini` + `backend/alembic/env.py` exist; `app/main.py` +
  `app/tasks.py` exist (the gaps feared at infra time are not present).
- `VITE_API_URL` in `.env.example` is `/api/v1` — correct, includes the
  `/api/v1` prefix the frontend client appends paths to.
- `GITHUB_OAUTH_REDIRECT_URI` vs `GITHUB_REDIRECT_URI`: **not a bug**.
  Compose deliberately maps `.env.example`'s `GITHUB_REDIRECT_URI` to the
  container var `GITHUB_OAUTH_REDIRECT_URI` the backend reads
  (commented in `docker-compose.yml` lines 57–59).
- `vite.config.ts` has **no `server.proxy`** — dev API calls go direct to
  `VITE_API_URL` (default `http://localhost:8000/api/v1`). Documented
  here; a proxy entry is a Phase 4 cleanup item.
- `docker-compose.yml` also sets `JWT_ACCESS_EXPIRE_MINUTES` /
  `JWT_REFRESH_EXPIRE_DAYS`, which the backend does not read (it reads
  `ACCESS_TOKEN_EXPIRE_MINUTES` / `REFRESH_TOKEN_EXPIRE_DAYS`, also set).
  Harmless duplicates; noted, not fixed in Phase 1.
- **Scanner tool versions pinned for Phase 2** (installed and verified
  on this VM during this run): Semgrep **1.187.0** (pip, in venv),
  Gitleaks **8.24.3** (`backend/tools/gitleaks`), reportlab **5.1.2**
  (pip, for Phase 4 PDF). Recorded in `backend/requirements.txt`.
  Semgrep's install pulled `starlette 1.10.0`, incompatible with
  FastAPI 0.115.6; starlette was pinned back to **0.41.3** and Semgrep
  still reports `1.187.0` and FastAPI imports cleanly. Residual
  `pip check` note: `sse-starlette 3.7.1` (a Semgrep dependency) wants
  starlette ≥ 0.49.1 — it is used only by Semgrep's app-server path,
  not the CLI scan path, so this is recorded, not blocking.
- OSV API is reachable from this VM: `curl` POST to
  `https://api.osv.dev/v1/querybatch` returns HTTP 200. (Raw `httpx`
  with default env fails here only because this sandbox's `NO_PROXY`
  contains a bare `[::1]` entry that httpx cannot parse; the backend's
  `services/ssrf.py:_make_client` already builds clients with
  `trust_env=False` and explicit proxy handling, and the live GitHub
  check above proves that path works.)

## 4. What is NOT verified / bypassed (honest status)

- **Docker `docker compose up --build`: BYPASSED per user instruction
  2026-11-26 night — code implemented, live flow not tested.**
  Docker containers cannot run on this VM (sandbox blocks namespaces);
  verification must happen on Abhay's laptop. Compose files, Dockerfiles
  and entrypoint were validated statically only (57 checks by the infra
  worker; env vars cross-checked 31/31).
- **Live GitHub OAuth: BYPASSED per user instruction 2026-11-26 night —
  code implemented, live flow not tested.** PKCE flow, token encryption
  and account matching by GitHub user ID are implemented and unit-tested
  in the auth suite; no real OAuth App / browser redirect was exercised.
  The laptop prompt in §5 includes the OAuth App setup steps for Abhay.
- **Live SMTP: not verified** — no SMTP is configured; the backend logs
  `EMAIL NOT SENT — no SMTP configured` and the dev-token flag covers
  local testing only. Email delivery is untested.
- **Phase 1 exit criteria:** all met **except** the Docker laptop
  verification, which is BYPASSED (not met, not failed). Phase 1 is
  therefore **functionally complete on this VM, with Docker + live OAuth
  bypassed** — it is not marked unconditionally complete.

## 5. Laptop verification prompt (ready to paste into Antigravity on Windows)

> **RiskScope Phase 1 — laptop verification (Docker + live flow).**
> Repo: local checkout of RiskScope (backend + frontend + docker-compose.yml).
> 1. Copy `.env.example` to `.env` and fill `SECRET_KEY` (any 32+ char
>    random string), `FERNET_KEY` (generate with
>    `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`).
>    Leave SMTP blank.
> 2. Run `docker compose up --build` from the repo root. Expect all 7
>    services (db, redis, api, worker, beat, frontend, nginx) to start;
>    `docker compose ps` should show them healthy/running.
> 3. Health: `curl http://localhost/health` (nginx) or
>    `curl http://localhost:8000/health` (api direct) → JSON with
>    `"status":"ok","db":"ok","redis":"ok"`.
> 4. Open `http://localhost` in the browser → RiskScope login page loads.
>    Register a new account with a strong password (10+ chars, upper +
>    lower + digit + special). **Note:** without SMTP the verification
>    email will not arrive — for this test set
>    `RISKSCOPE_DEV_EMAIL_TOKENS=true` in `.env`, restart the api
>    service, re-register, and take `dev_verification_token` from the
>    register response to verify via the UI/API.
> 5. Log in, submit `https://github.com/octocat/Hello-World`, start a
>    scan → expect scan status `failed` with error
>    `No package.json found — only Node.js/React projects are supported in v1.0`.
>    Then submit a small Node.js repo (e.g. a public repo with a
>    `package.json`) → expect scan status `partial` with error
>    `Ingest complete; scanners not yet implemented (Phase 2)` (scanners
>    land in Phase 2).
> 6. **GitHub OAuth App setup (optional, for the live-OAuth check):**
>    GitHub → Settings → Developer settings → OAuth Apps → New OAuth App.
>    Homepage URL `http://localhost`, Authorization callback URL
>    `http://localhost/api/v1/auth/github/callback`. Put the Client ID /
>    Client Secret into `.env` as `GITHUB_CLIENT_ID` /
>    `GITHUB_CLIENT_SECRET`, restart, click "Sign in with GitHub" and
>    confirm a new account is created/linked. (If you skip this, OAuth
>    stays bypassed — say so in your report.)
> 7. Report back: `docker compose ps` output, health JSON, each step's
>    pass/fail, and any error text verbatim. Do **not** merge, push, or
>    delete anything.

## 6. Known divergences from Phase 0 docs (for Phase 5 doc update)

- 7 extra auth-support tables beyond the 14 in `DATABASE.md`
  (`email_verification_tokens`, `github_oauth_accounts`,
  `login_attempts`, `oauth_states`, `password_reset_tokens`,
  `refresh_tokens`, `revoked_access_tokens` — see migration).
- `users.password_hash` is nullable (OAuth-only accounts have no password).
- FR-13 dedup returns the existing scan with HTTP **201** (same status
  as a fresh scan), not 200 — the scan object is correct; only the
  status code differs from a strict reading.
- Scan `partial` after ingest (Phase 1) is superseded by the real
  pipeline in Phase 2.
- A ZIP whose `package.json` sits inside a single top-level folder
  (not at the archive root) is rejected with the FR-11 message — correct
  per spec (package.json must be at root or a declared subdir), but a
  friendlier hint is a possible Phase 4 polish item.
- `SCAN_TIMEOUT_SECONDS` default 1800 (see §2) vs ARCHITECTURE §6.3's 600.

## 7. Files

- Backend: `backend/app/**`, `backend/tests/**`, `backend/alembic/**`
- Frontend: `frontend/src/**`
- Infra: `docker-compose.yml`, `docker-compose.override.yml`,
  `.env.example`, `backend/Dockerfile`, `frontend/Dockerfile`,
  `docker/nginx.conf`
