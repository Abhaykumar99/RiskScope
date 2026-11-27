# RiskScope — System Architecture

> **Project:** RiskScope — Automated Vulnerability Assessment & Prioritisation Platform
> **Author:** Abhay Kumar (B.Tech, Computer Science & Engineering — Final Year)
> **Phase:** 0 — Documentation only
> **Status:** Design document. No code has been built, no service has been run, and no
> tool (Docker, Semgrep, Gitleaks) has been verified on the documentation machine.
> Verification of the runtime stack happens on the developer laptop in Phase 1.
>
> **Related documents:** [SRS](SRS.md) · [Threat Model](THREAT_MODEL.md) · [Roadmap](ROADMAP.md)

---

## 1. Purpose and Scope

RiskScope ingests source-code repositories, runs static analysis and secret /
dependency scanning, correlates the raw tool output, prioritises findings by
exploitability and reachability, and produces human-readable reports for
developers and security reviewers.

This document defines the system architecture: components, their
responsibilities and interfaces, the deployment topology, the end-to-end
request flows, the API surface, authentication, storage, scaling, and failure
handling. It is the reference that Phase 1 implementation must follow; any
deviation from it is a design change and must be recorded in §11.

**Non-goals for this document:** detailed scanner rule lists (see SRS §4),
threat analysis (see [Threat Model](THREAT_MODEL.md)), and scheduling
(see [Roadmap](ROADMAP.md)).

---

## 2. Architectural Overview

### 2.1 Style

RiskScope is a **layered, service-oriented monolith with asynchronous workers**:

- A single **FastAPI backend** owns all business logic, persistence and the
  REST API.
- **Celery workers** perform all long-running, CPU-bound work (cloning,
  scanning, correlation, reporting) off the request path, so the API stays
  responsive while scans run.
- **Redis** is the Celery broker and result backend, and a short-lived cache.
- **PostgreSQL** is the single source of truth for all durable state.
- The **React frontend** is a single-page application (SPA) that talks to the
  backend only through the REST API — there is no direct browser-to-database
  or browser-to-worker path.

This style was chosen deliberately over a microservices design: a final-year
team of one cannot afford the operational overhead of many independently
deployed services, and the scan workload is naturally isolated in workers
anyway. The component boundaries below are kept clean so a service can be
split out later without rewriting callers.

### 2.2 Component Diagram

```mermaid
flowchart TB
    subgraph Client["Client tier"]
        Browser["Web browser<br/>React + TypeScript + Tailwind SPA"]
    end

    subgraph Edge["Edge / delivery"]
        Nginx["Nginx reverse proxy<br/>TLS termination, static files"]
    end

    subgraph App["Application tier"]
        API["FastAPI backend<br/>REST API · Auth · Validation<br/>Orchestration · Reporting"]
        Worker["Celery workers<br/>Scanner workers"]
        Beat["Celery Beat<br/>Scheduled scans & cleanup"]
    end

    subgraph Scanners["Scanner tools (invoked by workers)"]
        Semgrep["Semgrep<br/>SAST"]
        Gitleaks["Gitleaks<br/>Secret scanning"]
        OSV["OSV Scanner<br/>Dependency vulnerabilities"]
    end

    subgraph Data["Data tier"]
        Postgres[("PostgreSQL 16<br/>users · repos · scans<br/>findings · risk scores")]
        Redis[("Redis 7<br/>Celery broker · cache")]
        Storage["File storage<br/>uploads · scan workspaces<br/>generated reports"]
    end

    subgraph External["External services"]
        GitHub["GitHub / GitLab<br/>remote repositories"]
        OSVAPI["OSV.dev API<br/>vulnerability database"]
    end

    Browser -->|HTTPS / REST + JWT| Nginx
    Nginx -->|HTTP| API
    Nginx -->|static assets| Browser
    API -->|enqueue scan tasks| Redis
    API -->|SQL| Postgres
    API -->|read/write| Storage
    Worker -->|dequeue tasks| Redis
    Worker -->|SQL| Postgres
    Worker -->|read/write| Storage
    Worker --> Semgrep
    Worker --> Gitleaks
    Worker --> OSV
    Beat -->|schedule| Redis
    Worker -->|clone / fetch| GitHub
    OSV -->|advisory lookup| OSVAPI
    API -->|read-only queries| OSVAPI
```

### 2.3 Component Responsibilities

| Component | Responsibility | Technology |
|---|---|---|
| Frontend SPA | Dashboards, repository management, scan control, findings triage, report viewing/download | React 18, TypeScript, Tailwind CSS, Vite |
| Reverse proxy | TLS termination, static-file serving, request routing, rate-limit enforcement point | Nginx |
| Backend API | Authentication, authorisation, validation, scan orchestration, correlation, prioritisation, report generation | FastAPI (Python 3.12), SQLAlchemy 2, Pydantic v2 |
| Task queue | Reliable delivery of scan jobs to workers; scheduled jobs | Celery 5, Redis 7 |
| Scanner workers | Clone/fetch code, run Semgrep / Gitleaks / OSV Scanner, parse and normalise output, store findings | Celery workers, Python |
| Database | All durable state: users, organisations, repositories, scans, findings, evidence, risk scores, reports, audit log | PostgreSQL 16 |
| File storage | Uploaded archives, per-scan workspaces, generated PDF/JSON reports | Local filesystem volume (Phase 1); object storage later (see §8) |
| External: Git hosts | Source of repositories scanned by URL or upload | GitHub / GitLab over HTTPS |
| External: OSV.dev | Advisory data for dependency vulnerabilities | OSV.dev API (public, no key required for read queries) |

### 2.4 Technology Stack Summary

| Layer | Choice | Version (pinned in Phase 1) |
|---|---|---|
| Frontend | React + TypeScript + Tailwind CSS, Vite build | React 18, TS 5, Tailwind 3 |
| Backend | FastAPI + SQLAlchemy + Pydantic | Python 3.12, FastAPI 0.115+, SQLAlchemy 2 |
| Task queue | Celery + Redis | Celery 5.4+, Redis 7 |
| Database | PostgreSQL | 16 |
| Scanners | Semgrep, Gitleaks, OSV Scanner | Pinned per release (see SRS §4) |
| Containers | Docker + Docker Compose | Compose v2 |
| Reverse proxy | Nginx | 1.27 (alpine) |
| Migrations | Alembic | 1.13+ |

---

## 3. Frontend — React + TypeScript + Tailwind

### 3.1 Structure

```
frontend/
├── src/
│   ├── api/            # Typed API client (fetch wrappers, one module per resource)
│   ├── components/     # Reusable UI: tables, badges, modals, charts
│   ├── pages/          # Route views: Dashboard, Repositories, Scans, Findings, Reports, Settings
│   ├── hooks/          # Data fetching + auth state hooks
│   ├── store/          # Auth/session state (JWT in memory + refresh flow)
│   └── types/          # Types generated from / mirrored on the OpenAPI schema
└── public/
```

### 3.2 Design rules

1. **API-only communication.** The SPA calls the backend REST API exclusively.
   It never contacts PostgreSQL, Redis, or a scanner directly.
2. **Typed contracts.** All API payloads are TypeScript interfaces kept in sync
   with the backend's OpenAPI schema (`/openapi.json`). A mismatch is a bug,
   caught in Phase 1 by generating the frontend types from the schema.
3. **JWT handling.** The access token is held in memory (not `localStorage`)
   to reduce XSS persistence risk; the refresh token is stored in an
   HttpOnly, Secure, SameSite cookie set by the backend (see §7).
4. **Polling, not websockets, in Phase 1.** Scan progress is polled
   (`GET /api/v1/scans/{id}` every 5 s while a scan is active). WebSocket
   live updates are a Phase 2 enhancement, not a Phase 1 requirement.
5. **Role-aware UI.** Buttons and routes for admin actions (user management,
   API-key management) are hidden for non-admin roles; the backend still
   enforces the same check server-side — the UI is convenience, not security.

### 3.3 Key screens

| Screen | Purpose |
|---|---|
| Dashboard | Organisation risk summary, open findings by severity, recent scans, trend chart |
| Repositories | List / add (URL or ZIP upload) / remove repositories; per-repo scan history |
| Scan detail | Live status, per-scanner progress, findings list with filters |
| Finding detail | Severity, risk score breakdown, evidence (file, line, code snippet), remediation guidance, triage actions (confirm / false positive / suppress) |
| Reports | Generated reports with download (PDF, JSON) |
| Settings | Profile, organisation members, API keys |

---

## 4. Backend — FastAPI

### 4.1 Module layout

```
backend/
├── app/
│   ├── main.py            # App factory, middleware, router registration
│   ├── config.py          # Settings from environment variables only
│   ├── db.py              # SQLAlchemy engine / session factory
│   ├── security.py        # Password hashing, JWT issue/verify, API-key auth
│   ├── deps.py            # FastAPI dependencies: current user, org scope, DB session
│   ├── models/            # SQLAlchemy models (one file per table — see DATABASE.md)
│   ├── schemas/           # Pydantic request/response models
│   ├── routers/           # auth, organizations, repositories, scans, findings, reports
│   ├── services/          # Business logic: correlation, prioritisation, reporting
│   ├── tasks.py           # Celery task definitions (scan pipeline stages)
│   └── scanners/          # Adapters: semgrep.py, gitleaks.py, osv.py (parse + normalise)
├── alembic/               # Database migrations
└── tests/
```

### 4.2 Design rules

1. **Thin routers, fat services.** Routers validate input and map to HTTP;
   all business rules live in `services/`, which are independently testable
   without HTTP.
2. **Scanner adapters.** Each scanner has one adapter module with a single
   contract: `run(workspace_path) -> list[RawFinding]`. Swapping a scanner
   version or adding a new one touches one module only.
3. **No secrets in code or logs.** Configuration comes from environment
   variables; secrets are never logged (see [Threat Model](THREAT_MODEL.md)).
4. **Every mutating request is audited.** Create/update/delete/triage actions
   write a row to `audit_logs` (see [DATABASE.md](DATABASE.md)).
5. **Organisation scoping on every query.** All repository/scan/finding
   queries are filtered by the caller's organisation; there is no endpoint
   that returns cross-organisation data.

### 4.3 Background work

All work that can take more than ~2 seconds runs in Celery, never in the
request handler:

| Task | Trigger | Queue |
|---|---|---|
| `scan_pipeline` | Scan created (API) or scheduled (Beat) | `scans` |
| `ingest_repository` | Repository added by URL or upload | `scans` |
| `run_semgrep`, `run_gitleaks`, `run_osv` | Chained inside `scan_pipeline` | `scans` |
| `correlate_findings` | After all scanners finish | `scans` |
| `compute_risk_scores` | After correlation | `scans` |
| `generate_report` | Report requested, or scan completes (if auto-report on) | `reports` |
| `cleanup_workspaces` | Nightly (Beat) | `maintenance` |
| `retention_purge` | Weekly (Beat) | `maintenance` |

Celery Beat schedules `cleanup_workspaces` nightly and `retention_purge`
weekly; recurring scans are user-configured per repository and also driven
by Beat entries created at scan-schedule time.

---

## 5. Data Tier

### 5.1 PostgreSQL

PostgreSQL 16 is the system of record. The full schema — tables, columns,
indexes, relationships, retention and migration policy — is defined in
[DATABASE.md](DATABASE.md). Key points for the architecture:

- One database, one schema (`public`) in Phase 1; multi-tenancy is by
  `organization_id` foreign keys, not by separate databases or schemas.
- All timestamps are `TIMESTAMPTZ` stored in UTC; the frontend renders them
  in the user's local timezone.
- Findings, evidence and risk scores are append-mostly: triage changes a
  finding's *status*, it never rewrites the scanner's original output.
  The raw scanner output is kept in `evidences` so any result can be
  re-derived and audited.

### 5.2 Redis

Redis 7 plays two roles:

1. **Celery broker + result backend** — task delivery and task-result storage.
   Task payloads carry only IDs (scan id, repository id), never file contents
   or secrets.
2. **Cache** — short-lived (TTL ≤ 15 min) dashboard aggregates and scan-status
   snapshots. The cache is a performance aid only; every cached value can be
   recomputed from PostgreSQL, so losing Redis never loses data.

### 5.3 File storage

| Area | Location (container) | Contents | Lifetime |
|---|---|---|---|
| Uploads | `/data/uploads/{org_id}/{repo_id}/` | User-uploaded ZIP archives | Until ingest completes, then deleted |
| Scan workspaces | `/data/workspaces/{scan_id}/` | Cloned repo / extracted archive, scanner outputs | Until scan completes + 24 h grace, then purged by `cleanup_workspaces` |
| Reports | `/data/reports/{org_id}/{report_id}.pdf` (and `.json`) | Generated reports | Per retention policy in [DATABASE.md](DATABASE.md) §7 |

**Isolation rules:**

- Workspaces are per-scan directories with `0700` permissions, owned by the
  worker user; one scan can never read another scan's workspace.
- Uploaded archives are extracted only inside their own workspace, with
  path-traversal protection (no absolute paths, no `..` entries, no symlinks
  escaping the workspace).
- Repository URLs are fetched by the worker, never by the browser; the
  backend validates the URL scheme (`https` only) and blocks private /
  loopback addresses (SSRF protection — see [Threat Model](THREAT_MODEL.md)).
- Report files are served only through the API after an authorisation check;
  the storage directory is never exposed directly over HTTP.

---

## 6. Docker Compose Topology (Design — Not Yet Implemented)

> **Status: design only.** No `docker-compose.yml` has been written and no
> container has been started on the documentation machine. Docker, Semgrep
> and Gitleaks are not installed in the documentation environment, and
> containers cannot start there. This topology is the target for Phase 1,
> to be built and verified on the developer laptop.

### 6.1 Services

```mermaid
flowchart LR
    subgraph Compose["Docker Compose network: riskscope-net (bridge)"]
        NginxC["nginx<br/>:80 / :443"]
        FrontendC["frontend<br/>:3000 (build)"]
        APIC["api<br/>:8000"]
        WorkerC["worker<br/>Celery"]
        BeatC["beat<br/>Celery Beat"]
        DBC["db<br/>postgres:16 :5432"]
        RedisC["redis<br/>redis:7 :6379"]
    end

    NginxC --> FrontendC
    NginxC --> APIC
    APIC --> DBC
    APIC --> RedisC
    WorkerC --> DBC
    WorkerC --> RedisC
    BeatC --> RedisC
```

| Service | Image (planned) | Ports (host) | Depends on |
|---|---|---|---|
| `nginx` | `nginx:1.27-alpine` | `80`, `443` | `frontend`, `api` |
| `frontend` | Built from `frontend/Dockerfile` (Node build → Nginx static) | — (via nginx only) | — |
| `api` | Built from `backend/Dockerfile` | `8000` (dev only; via nginx in prod) | `db`, `redis` |
| `worker` | Same image as `api`, Celery entrypoint | — | `db`, `redis` |
| `beat` | Same image as `api`, Beat entrypoint | — | `redis` |
| `db` | `postgres:16-alpine` | `5432` (dev only) | — |
| `redis` | `redis:7-alpine` | `6379` (dev only) | — |

In the production Compose profile, only ports `80`/`443` are published on
the host; `db` and `redis` are reachable only inside the Compose network.
The development profile additionally publishes `8000`, `5432`, and `6379`
for local debugging.

### 6.2 Networks and volumes

| Network / Volume | Purpose |
|---|---|
| `riskscope-net` (bridge, internal) | All inter-service traffic; no service besides `nginx` is reachable from the host in production |
| `pg_data` (named volume) | PostgreSQL data directory — the only volume that must survive restarts |
| `redis_data` (named volume) | Redis persistence (AOF); safe to lose, kept for task-result continuity |
| `riskscope_data` (named volume) | `/data` — uploads, workspaces, reports (see §5.3) |

### 6.3 Environment configuration

All configuration is via environment variables loaded from a `.env` file
that is **never committed**. Required variables (Phase 1 to confirm the
final list when the Compose file is written):

| Variable | Purpose |
|---|---|
| `DATABASE_URL` | PostgreSQL connection string |
| `REDIS_URL` | Redis connection string |
| `SECRET_KEY` | JWT signing key (min. 32 random bytes) |
| `ACCESS_TOKEN_EXPIRE_MINUTES` | Default 30 |
| `REFRESH_TOKEN_EXPIRE_DAYS` | Default 7 |
| `DATA_DIR` | Root of uploads / workspaces / reports |
| `ALLOWED_ORIGINS` | CORS origins for the frontend |
| `MAX_UPLOAD_MB` | Upload size cap (default 200) |
| `SCAN_TIMEOUT_SECONDS` | Per-scanner timeout (default 600) |

---

## 7. Authentication and Authorisation (JWT Design)

### 7.1 Token model

| Token | Transport | Lifetime | Purpose |
|---|---|---|---|
| Access token (JWT) | `Authorization: Bearer <token>` header | 15 minutes (proposed — SRS D-01, decision due 2026-12-03) | Authorises API calls |
| Refresh token (JWT) | HttpOnly, Secure, SameSite=Lax cookie | 7 days | Obtains a new access token; rotated on each use |
| API key | `X-API-Key` header | Until revoked (no expiry by default) | Machine-to-machine access (CI pipelines); scoped to one organisation |

- **Signing:** HS256 with `SECRET_KEY` in Phase 1. RS256 with a key pair is
  the documented upgrade path if a second service ever needs to verify
  tokens independently; it is not required while the API is the only
  verifier.
- **Claims (access token):** `sub` (user id), `org_id`, `role`, `iat`, `exp`,
  `jti` (unique token id, used for revocation checks on logout).
- **Password storage:** Argon2id hashing (via `passlib`/`argon2-cffi`).
  Passwords are never stored or logged in any other form.
- **Refresh rotation:** each use of a refresh token issues a new refresh
  token and invalidates the old one; reuse of an already-rotated token
  revokes the whole token family (detects token theft).

### 7.2 Roles

| Role | Capabilities |
|---|---|
| `admin` | All of the below, plus manage organisation members, roles, and API keys |
| `analyst` | Create scans, triage findings, generate reports, manage repositories |
| `viewer` | Read-only: view dashboards, scans, findings, reports |

Roles are per-organisation: a user can be `admin` in one organisation and
`viewer` in another. The JWT carries the role for the organisation in the
current session; switching organisation re-issues the token.

### 7.3 Authorisation enforcement

1. `deps.get_current_user` verifies the JWT signature, expiry and `jti`.
2. `deps.require_org_role(minimum_role)` checks the user's membership and
   role in the organisation named by the request path/body.
3. Every repository/scan/finding query adds `organization_id = current org`
   — enforced in the service layer, not left to individual routers.
4. API keys authenticate as a synthetic user with role `analyst` and are
   restricted to scan-trigger and read endpoints; they cannot manage users
   or other API keys.

### 7.4 Login / refresh flow

```mermaid
sequenceDiagram
    participant U as User / SPA
    participant A as FastAPI
    participant DB as PostgreSQL
    U->>A: POST /api/v1/auth/login {email, password}
    A->>DB: Load user + verify Argon2id hash
    DB-->>A: User record
    A-->>U: Access token (header/body) + refresh cookie
    U->>A: GET /api/v1/scans (Bearer access token)
    A-->>U: 200 scan list
    Note over U,A: Access token expires after 15 min (proposed, SRS D-01)
    U->>A: POST /api/v1/auth/refresh (cookie)
    A-->>U: New access token + rotated refresh cookie
    U->>A: POST /api/v1/auth/logout
    A->>DB: Revoke jti (blocklist)
    A-->>U: 204 + clear cookie
```

---

## 8. Request Flows

### 8.1 End-to-end scan flow (ingest → queue → scan → correlate → prioritise → report)

Numbered steps — this is the pipeline the whole system is built around:

1. **Ingest.** The user adds a repository by URL or ZIP upload
   (`POST /api/v1/repositories`). The API validates the input, creates the
   `repositories` row (status `pending`), and stores an upload under
   `/data/uploads/` if supplied.
2. **Scan creation.** The user (or a schedule, or an API key) creates a scan
   (`POST /api/v1/repositories/{id}/scans`). The API creates a `scans` row
   (status `queued`) and enqueues `scan_pipeline` on Celery. The API
   returns immediately with the scan id — the HTTP request does not wait
   for the scan.
3. **Queue.** Celery delivers the task to an available worker via Redis.
   If no worker is available the task waits in the queue; the scan row
   stays `queued` and the UI polls its status.
4. **Fetch.** The worker prepares an isolated workspace
   (`/data/workspaces/{scan_id}/`) and fetches the code: `git clone --depth 1`
   for URL repositories, or archive extraction for uploads.
5. **Scan.** The worker runs the three scanners, each in its own step with
   its own timeout (default 600 s):
   - **Semgrep** — static analysis (SAST) rules over the source tree.
   - **Gitleaks** — secret detection over files and git history.
   - **OSV Scanner** — dependency manifest parsing and advisory lookup
     against OSV.dev.
   Each scanner's raw JSON output is saved under the workspace and parsed
   into normalised `RawFinding` records.
6. **Correlate.** The worker deduplicates findings (same rule + same file +
   same line, or same secret fingerprint, or same dependency + advisory),
   merges duplicates into one `findings` row, and links each finding to its
   `evidences` (file, line range, code snippet, scanner output reference).
   Findings that match a dependency already flagged by Semgrep are linked,
   not duplicated.
7. **Prioritise.** The worker computes a risk score per finding
   (`risk_scores` table) from: severity, CVSS where available, exploitability
   signals, and **reachability** — whether the vulnerable code or dependency
   is reachable from an entry point (see [DATABASE.md](DATABASE.md) §2.9 and
   SRS §4). Reachable + high-severity findings rank first.
8. **Persist.** The worker writes findings, evidences, dependencies, secrets,
   reachability and risk-score rows in a single transaction, then marks the
   scan `completed` (or `failed`, with an error message, if a stage failed).
9. **Report.** If auto-report is enabled for the repository, the worker
   enqueues `generate_report`; otherwise a report is generated on demand
   (`POST /api/v1/scans/{id}/reports`). Reports are rendered to PDF and JSON
   and stored under `/data/reports/`.
10. **Notify / review.** The UI polls the scan to `completed`, the user
    reviews prioritised findings, triages them (confirm / false positive /
    suppress), and downloads the report. Every triage action is written to
    `audit_logs`.

```mermaid
sequenceDiagram
    participant U as User / SPA
    participant A as FastAPI API
    participant Q as Redis / Celery
    participant W as Scanner worker
    participant S as Scanners<br/>Semgrep · Gitleaks · OSV
    participant DB as PostgreSQL
    participant FS as File storage

    U->>A: POST /repositories/{id}/scans
    A->>DB: INSERT scans (status=queued)
    A->>Q: Enqueue scan_pipeline(scan_id)
    A-->>U: 201 {scan_id, status=queued}
    Q->>W: Deliver task
    W->>DB: UPDATE scans status=running
    W->>FS: Create workspace /data/workspaces/{scan_id}/
    W->>FS: Clone repo / extract upload
    W->>S: Run Semgrep, Gitleaks, OSV Scanner
    S-->>W: Raw JSON outputs
    W->>FS: Save raw outputs in workspace
    W->>W: Correlate + deduplicate
    W->>W: Compute reachability + risk scores
    W->>DB: INSERT findings, evidences, risk_scores (one transaction)
    W->>DB: UPDATE scans status=completed
    W->>Q: Enqueue generate_report (if auto-report)
    U->>A: GET /scans/{id} (poll)
    A->>DB: SELECT scan + findings
    A-->>U: 200 completed + prioritised findings
```

### 8.2 Other flows

| Flow | Path |
|---|---|
| Repository upload | SPA → `POST /repositories` (multipart) → API stores ZIP → ingest task → repo `ready` |
| Finding triage | SPA → `PATCH /findings/{id}` (status + note) → API → `audit_logs` row |
| Report download | SPA → `GET /reports/{id}/download` → API checks org + role → streams file from `/data/reports/` |
| Scheduled scan | Celery Beat → `scan_pipeline` for each repository with a schedule → same as §8.1 from step 3 |
| API-key scan trigger | CI → `POST /repositories/{id}/scans` with `X-API-Key` → same as §8.1 from step 2 |

---

## 9. API Overview

Base path: `/api/v1`. All responses are JSON. All endpoints except
`POST /auth/login` and `POST /auth/refresh` require authentication.
The authoritative contract is the OpenAPI schema served at `/openapi.json`
once the backend exists; this table is the design that schema must match.

### 9.1 Auth

| Method | Path | Purpose |
|---|---|---|
| POST | `/auth/register` | Register a new user (creates a personal organisation unless `organization_id` supplied) |
| POST | `/auth/login` | Authenticate with email + password; returns access token, sets refresh cookie |
| POST | `/auth/refresh` | Exchange a valid refresh cookie for a new access/refresh pair |
| POST | `/auth/logout` | Revoke the current tokens (access `jti` blocklisted, refresh family revoked) |
| GET | `/auth/me` | Return the current user's profile and organisations |

### 9.2 Organisations

| Method | Path | Purpose |
|---|---|---|
| GET | `/organizations` | List organisations the user belongs to |
| POST | `/organizations` | Create an organisation (caller becomes `admin`) |
| GET | `/organizations/{org_id}` | Organisation detail |
| PATCH | `/organizations/{org_id}` | Update organisation name/settings (`admin` only) |
| GET | `/organizations/{org_id}/members` | List members and roles |
| POST | `/organizations/{org_id}/members` | Invite/add a member (`admin` only) |
| PATCH | `/organizations/{org_id}/members/{user_id}` | Change a member's role (`admin` only) |
| DELETE | `/organizations/{org_id}/members/{user_id}` | Remove a member (`admin` only) |

### 9.3 Repositories

| Method | Path | Purpose |
|---|---|---|
| GET | `/organizations/{org_id}/repositories` | List repositories (paginated, filterable by status) |
| POST | `/organizations/{org_id}/repositories` | Add a repository by URL or ZIP upload |
| GET | `/repositories/{repo_id}` | Repository detail + latest scan summary |
| PATCH | `/repositories/{repo_id}` | Update name, URL, scan schedule, auto-report flag |
| DELETE | `/repositories/{repo_id}` | Delete repository and its scans/findings (soft-delete; see DATABASE.md §7) |

### 9.4 Scans

| Method | Path | Purpose |
|---|---|---|
| GET | `/repositories/{repo_id}/scans` | Scan history for a repository |
| POST | `/repositories/{repo_id}/scans` | Start a new scan (queues `scan_pipeline`) |
| GET | `/scans/{scan_id}` | Scan status, per-scanner progress, summary counts |
| POST | `/scans/{scan_id}/cancel` | Request cancellation of a queued/running scan |
| GET | `/scans/{scan_id}/findings` | Findings for a scan (filter by severity/status, paginated) |

### 9.5 Findings

| Method | Path | Purpose |
|---|---|---|
| GET | `/organizations/{org_id}/findings` | Cross-repository findings list (filter by severity, status, scanner, risk band) |
| GET | `/findings/{finding_id}` | Finding detail with evidence and risk-score breakdown |
| PATCH | `/findings/{finding_id}` | Triage: set status (`open`, `confirmed`, `false_positive`, `suppressed`, `resolved`) + note |
| GET | `/findings/{finding_id}/evidence` | Evidence records for a finding |

### 9.6 Reports

| Method | Path | Purpose |
|---|---|---|
| GET | `/scans/{scan_id}/reports` | Reports generated for a scan |
| POST | `/scans/{scan_id}/reports` | Generate a report (format: `pdf` or `json`) |
| GET | `/reports/{report_id}` | Report metadata |
| GET | `/reports/{report_id}/download` | Download the report file |
| DELETE | `/reports/{report_id}` | Delete a report (`admin`/`analyst`) |

### 9.7 API keys

| Method | Path | Purpose |
|---|---|---|
| GET | `/organizations/{org_id}/api-keys` | List API keys (only prefixes + metadata shown; full key shown once at creation) |
| POST | `/organizations/{org_id}/api-keys` | Create an API key (`admin` only) |
| DELETE | `/organizations/{org_id}/api-keys/{key_id}` | Revoke an API key (`admin` only) |

### 9.8 Common conventions

- **Pagination:** `?page=1&size=20` (max `size=100`); responses include
  `total`, `page`, `size`.
- **Errors:** RFC 7807-style body — `{ "detail": "...", "code": "..." }`
  with standard HTTP status codes (400 validation, 401 unauthenticated,
  403 unauthorised, 404 not found, 409 conflict, 429 rate-limited, 500).
- **Rate limiting:** 100 requests/minute per authenticated user, 10/minute
  for `/auth/login` per IP (brute-force mitigation); enforced at Nginx and
  re-checked in the API.
- **Idempotency:** `POST /repositories/{id}/scans` accepts an
  `Idempotency-Key` header; a repeated key within 24 h returns the original
  scan instead of starting a duplicate.

---

## 10. Scaling

The design scales in the order the bottlenecks actually appear; no step is
taken before it is needed.

| Bottleneck | Response |
|---|---|
| More concurrent scans | Add `worker` replicas (`docker compose up --scale worker=N`); workers are stateless — state lives in PostgreSQL/Redis and workspaces are per-scan |
| API load | Add `api` replicas behind Nginx; the API holds no in-process state except the JWT key |
| Database load | Add read replicas for dashboard/report queries; add indexes per slow-query evidence (never speculatively) |
| Large repositories | Raise `SCAN_TIMEOUT_SECONDS` per repository; split Semgrep/Gitleaks/OSV into parallel Celery tasks instead of sequential steps |
| Report generation | Move to the dedicated `reports` queue so report rendering never starves scans |
| File storage | Replace the `riskscope_data` volume with S3-compatible object storage; the storage layer is a single interface in the backend, so the swap is localised |
| Multi-tenancy growth | If one organisation's data dominates, partition `findings` by `organization_id` (PostgreSQL declarative partitioning) |

**What is explicitly not scaled in Phase 1:** horizontal PostgreSQL
sharding, multi-region deployment, and Kubernetes. The Compose topology in
§6 is the deployment target for the final-year demo and evaluation.

---

## 11. Deployment

### 11.1 Environments

| Environment | Purpose | How it runs |
|---|---|---|
| Development | Local coding and manual testing | `docker compose up` (dev profile) on the developer laptop |
| Evaluation / demo | The instance shown to examiners | Same Compose file, production profile, on the developer laptop or a single cloud VM |
| (No separate staging) | A one-person team does not need a staging environment; the dev Compose stack is the test bed | — |

### 11.2 Release process (Phase 1)

1. Code merged to `main` only via pull request (no direct pushes).
2. Alembic migration generated and reviewed alongside the code change.
3. `docker compose build` + full test suite run on the developer laptop.
4. Tag the release (`v0.x.y`); record the scanner versions pinned in that
   release in the release notes, since scanner version changes alter results.
5. Deploy by pulling the tagged images and running
   `docker compose up -d` with the production profile.

### 11.3 Backups

- PostgreSQL: nightly `pg_dump` to the `riskscope_data` volume, retained
  7 days; restore is verified by restoring to a scratch database at least
  once before the final evaluation (decision: owner Abhay Kumar,
  before final demo — see [Roadmap](ROADMAP.md)).
- Redis: no backup — all Redis content is reconstructible from PostgreSQL
  except in-flight tasks, which are re-queued on worker restart.
- File storage: included in the same backup routine as the database dump
  (reports and uploads are small in the evaluation deployment).

---

## 12. Failure Modes and Recovery

| Failure | Detection | Impact | Recovery |
|---|---|---|---|
| Worker crashes mid-scan | Celery task heartbeat lost; scan stays `running` past `SCAN_TIMEOUT_SECONDS` | That scan stalls | A Beat watchdog task marks stale `running` scans `failed` with `error="worker lost"`; user can re-run the scan; workspace is cleaned up |
| Scanner times out | Per-scanner timeout in the worker | One scanner's results missing | Scan completes with status `partial` and records which scanner failed; the other scanners' findings are still saved |
| Scanner returns malformed output | Adapter parse error | That scanner's findings lost | Same as above (`partial`); raw output kept in the workspace for diagnosis |
| PostgreSQL unavailable | API/worker connection errors | API returns 503; workers retry with backoff | Compose `restart: unless-stopped`; on recovery, workers resume queued tasks — no scan data is lost because tasks persist in Redis + DB rows |
| Redis unavailable | Celery broker errors | No new tasks can be queued; API scan creation returns 503 | API degrades gracefully (reads still work); on Redis recovery, queued work resumes |
| Disk full (workspaces) | Disk-usage check in `cleanup_workspaces` | New scans fail at workspace creation | Nightly cleanup purges workspaces older than 24 h after scan completion; alert threshold at 80% disk use |
| Bad repository URL / clone failure | `git clone` non-zero exit | Scan fails at ingest | Scan marked `failed` with the clone error; repository stays usable for a retry with a corrected URL |
| Oversized upload | Size check before extraction | Upload rejected | API returns 413 with the configured limit; nothing is written to disk |
| Malicious archive (zip-slip / zip bomb) | Extraction guardrails (§5.3) | Rejected at ingest | Upload rejected, file deleted, event written to `audit_logs` |
| JWT secret leaked / rotated | Manual decision | All existing tokens invalid | Rotate `SECRET_KEY`, restart API; users log in again; refresh families revoked |
| Report generation fails | Task exception | No report file | Report row marked `failed`; user can retry generation; scan findings are unaffected |

**General principles:** no failure in a worker can corrupt the API's data
(all writes go through transactions); no failure loses already-persisted
findings (findings are written before the scan is marked complete); and
every failure leaves a diagnosable record — a scan `error` field, a task
log, or an `audit_logs` row.

---

## 13. Decisions (ADRs-lite)

| # | Decision | Alternatives considered | Rationale | Status |
|---|---|---|---|---|
| ADR-01 | **FastAPI** for the backend | Django, Flask, Express (Node) | Async-native, automatic OpenAPI docs, Pydantic validation, small footprint; the team works in Python and the scanners are Python-invoked CLIs, so one language covers backend + workers | Accepted |
| ADR-02 | **Celery + Redis** for background work | In-process threads, RQ, RabbitMQ | Scans run minutes and must survive API restarts; Celery gives retries, routing (separate `reports`/`maintenance` queues) and Beat scheduling in one system; Redis is simpler to operate than RabbitMQ for a single-team deployment | Accepted |
| ADR-03 | **PostgreSQL** for durable state | SQLite, MySQL, MongoDB | Relational integrity matters (findings ↔ evidence ↔ risk scores); JSONB covers the semi-structured scanner output; Alembic migrations; the strongest fit for audit and reporting queries | Accepted |
| ADR-04 | **Semgrep** for SAST | CodeQL, Bandit, SonarQube | Fast, rule-based, runs offline with a broad rule set, JSON output is easy to parse, no server component to operate; CodeQL needs far more compute per scan | Accepted |
| ADR-05 | **Gitleaks** for secret scanning | TruffleHog, git-secrets | Purpose-built for secrets in code and git history, low false-positive rate on the default config, JSON output, single binary | Accepted |
| ADR-06 | **OSV Scanner** for dependencies | Snyk, Dependabot, `pip-audit` | Open, offline-capable, covers many ecosystems via OSV.dev advisories, no vendor account or API key, JSON output matches the other adapters | Accepted |
| ADR-07 | **React + TypeScript + Tailwind** for the frontend | Vue, plain HTML/JS, Next.js | Component model fits dashboards/tables, TypeScript catches API-contract drift, Tailwind speeds up consistent styling; Next.js SSR is unnecessary for an authenticated SPA | Accepted |
| ADR-08 | **Docker Compose** (single host) for deployment | Kubernetes, bare-metal install, PaaS | One host is enough for the evaluation deployment; Compose gives reproducible services, networks and volumes with minimal operational load; Kubernetes is out of scope for a final-year project | Accepted |
| ADR-09 | **JWT access + rotating refresh tokens** for auth | Server-side sessions, OAuth-only login | Stateless API auth scales with replicas, refresh rotation limits the damage of a stolen token, no session store to operate; OAuth (GitHub login) is a Phase 2 option | Accepted |
| ADR-10 | **Local filesystem volumes** for file storage in Phase 1 | S3-compatible object storage from day one | Simpler to run and back up on one host; the storage interface is isolated behind one module so the swap to object storage is a contained change (see §10) | Accepted |

---

## 14. Open Decisions

| Decision | Options | Owner | Decide by |
|---|---|---|---|
| Scanner version pinning per release | Pin exact versions in the release notes vs. pin in the worker image only | Abhay Kumar | Phase 1 build (before first scan test) |
| Report PDF rendering library | WeasyPrint vs. ReportLab | Abhay Kumar | Phase 1, report feature |
| GitHub OAuth login | Add as an alternative login in Phase 2, or stay email/password only | Abhay Kumar | Phase 2 planning |

No open decision blocks Phase 1: each has a default (pin in the worker
image; WeasyPrint; email/password only) that applies until it is revisited.

---

## 15. Traceability

| Requirement (SRS) | Covered here |
|---|---|
| Repository ingest (URL + upload) | §5.3, §8.1 steps 1–4 |
| Multi-scanner analysis | §2.3, §4.3, §8.1 step 5 |
| Correlation & deduplication | §8.1 step 6 |
| Risk-based prioritisation incl. reachability | §8.1 step 7 |
| Reporting (PDF/JSON) | §8.1 steps 9–10, §9.6 |
| Authentication & roles | §7 |
| Audit logging | §4.2 rule 4, §12 |

*Document status: Phase 0 design. Nothing in this document claims any
component was built, run, or tested.*

---

## Implementation notes — Phase 5 (2026-11-26, dated; the design above is unchanged)

- **Scan `partial` after ingest (Phase 1) is superseded.** In Phase 1 a scan
  ended `partial` with "Ingest complete; scanners not yet implemented
  (Phase 2)". Since Phase 2 the pipeline runs Semgrep + Gitleaks + OSV +
  config checks, then Phase 3 correlation/scoring; `partial` now means one
  engine failed and names the failed engine(s).
- **New endpoints since Phase 0:** `GET /scans` (global scan list, Phase 4),
  `GET /organizations/{org_id}/dashboard` (Phase 4),
  `GET /organizations/{org_id}/findings` (Phase 3),
  `GET /reports/{id}` + `GET /reports/{id}/download` (Phase 4).
- **Vite dev proxy (Phase 4).** `frontend/vite.config.ts` proxies `/api` to
  `http://localhost:8000`; the Docker frontend uses nginx for the same job.
- **Fix guidance is a shared module** (`backend/app/services/fix_guidance.py`,
  Phase 4): the finding-detail API and the PDF report show identical text.
  Fixed versions come from OSV evidence only and are never invented.
- **Beat tasks (Phase 5).** `cleanup_workspaces` (workspaces older than 24 h)
  and `purge_old_reports` (reports older than `REPORT_RETENTION_DAYS`, 90)
  run nightly via Celery beat (`backend/app/celery_app.py`).
- **Dependency pins corrected (Phase 5, C-SUP-1).** A clean
  `pip install -r backend/requirements.txt` failed before Phase 5:
  semgrep 1.187.0 needs `pyjwt>=2.15.0` and (via `mcp`) `pydantic>=2.11.0`,
  but the file pinned PyJWT 2.10.1 / pydantic 2.10.4. Both pins were raised
  to the versions the working venv already had (2.15.1 / 2.14.4); a clean
  install now resolves and `pip check` is clean. A clean install resolves
  `sse-starlette` to 3.0.3, compatible with the pinned starlette 0.41.3.
- **No container sandbox on this VM (residual risk R-01).** Scanners run
  in-process on the host, not in a per-scan container. The mitigations that
  do hold: never execute scanned code, no install/build hooks, git clone
  with `core.hooksPath=/dev/null`, static-only reachability, no credentials
  in the scan workspace, per-scan workspace deleted afterwards. A real
  per-scan sandbox is future work (see `docs/PHASE5_REPORT.md`).
- **OSV has no result cache (C-API-1 gap).** Queries are batched per scan
  (`querybatch` + one detail fetch per vuln) and de-duplicated within a scan,
  but there is no cross-scan cache with TTL; a re-scan re-queries OSV.
