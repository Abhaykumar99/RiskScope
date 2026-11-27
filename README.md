# RiskScope

**Intelligent GitHub Repository Security Analysis and Vulnerability Prioritization Platform**

RiskScope is a B.Tech final-year cybersecurity project that analyses a GitHub repository (or an uploaded code archive), finds security weaknesses in its code, secrets, and third-party dependencies, and then prioritises what to fix first — so a developer spends time on the vulnerabilities that actually matter, not on a long, unranked list of findings.

> **Status 2026-11-26 (night, marathon run): Phases 1–5 verified — submission 2026-11-27.**
> Phase 1 (auth, ingest, database, Docker skeleton) is built and verified on
> this VM: backend 45 tests passed, frontend 31 tests passed, live end-to-end
> register → verify → login → submit → scan verified on 2026-11-26 (see
> `docs/PHASE1_REPORT.md`). Phase 2 (Semgrep + Gitleaks + OSV scanners) and
> Phase 3 (correlation, reachability, risk scoring) are verified — backend
> 70 tests passed, live scan of the labelled fixture completes with 18
> prioritised findings (`docs/PHASE2_REPORT.md`, `docs/PHASE3_REPORT.md`).
> Phase 4 (dashboard, findings explorer, PDF/JSON reports) is verified —
> backend 75 tests passed, frontend 37 tests passed, live E2E dashboard +
> triage + PDF/JSON export all OK (`docs/PHASE4_REPORT.md`). Phase 5
> (hardening) is verified — full suite from a clean checkout: backend 82
> passed, frontend 37 passed (`docs/PHASE5_REPORT.md`). Phase 6 evaluation
> is **no longer blocked** — the evaluation ran 2026-11-27 (~03:00–
> 03:15 IST) on the user's explicit informed go-ahead, and the
> measured numbers are in `research/RESULTS.md` §5–§6 and §3 below.
> The benchmark was n = 3 repos, not the planned 9–13 — see §3.
> Demo walkthrough in `docs/DEMO.md`. Docker
> `docker compose up --build` and live GitHub OAuth are **BYPASSED per user
> instruction 2026-11-26 night — code implemented, live flow not tested**
> (Docker cannot run on this VM; laptop verification prompt in
> `docs/PHASE1_REPORT.md` §5). Run locally without Docker: `backend` via
> uvicorn, `frontend` via Vite — see `docs/DEMO.md`.

---

## 1. What problem does RiskScope solve?

Security scanners already exist, and they are good at finding things. The problem they leave behind is volume and noise:

1. A single repository scan can return hundreds of findings.
2. Most findings carry a generic severity (for example, a CVSS score) that says nothing about whether the vulnerable code is actually reachable, whether the vulnerable function is ever called, or whether the secret is a real credential or a test placeholder.
3. Developers therefore either fix findings in arbitrary order, or ignore the report altogether.

RiskScope addresses the second and third points. It combines findings from multiple analysers, removes duplicates, checks whether vulnerable code is reachable from the application's entry points, checks whether a dependency vulnerability is actually exercised, and produces a single prioritised list with a short, evidence-based reason for each ranking. The goal is a report a developer can act on in one sitting, not a report they have to triage by hand first.

## 2. What RiskScope does (planned)

| Capability | Description |
|---|---|
| Repository intake | Accept a public GitHub repository URL, an explicitly authorised private GitHub repository, or a ZIP upload of source code. |
| Static analysis | Run Semgrep over the source code to find insecure code patterns. |
| Secret detection | Run Gitleaks to find committed credentials, tokens, and keys. |
| Dependency analysis | Resolve the project's dependencies and check them against the OSV (Open Source Vulnerabilities) API. |
| Correlation | Deduplicate findings that describe the same underlying issue and merge evidence from more than one analyser. |
| Reachability analysis | Determine whether vulnerable code or a vulnerable dependency is reachable from application entry points, and use that as a prioritisation signal. |
| Prioritisation | Rank findings by a documented scoring model (severity, reachability, exploitability context, and confidence) rather than by raw severity alone. |
| Dashboard and reports | Present findings in a web dashboard with filtering, a per-finding evidence view, and exportable reports (PDF and JSON). |

Out of scope for this project: automatic code fixing, runtime/penetration testing, monitoring a repository continuously after a scan, and analysis of languages outside the supported set defined in §4.

## 3. Tech stack

| Layer | Technology | Role |
|---|---|---|
| Frontend | React + TypeScript + Tailwind CSS | Dashboard, finding explorer, scan submission and reports UI. |
| Backend API | Python + FastAPI | REST API, authentication, scan orchestration, report generation. |
| Database | PostgreSQL | Users, repositories, scans, findings, and prioritisation results. |
| Task queue | Celery + Redis | Asynchronous scan jobs so long scans do not block the API. |
| Scanners | Semgrep, Gitleaks, OSV API | Static analysis, secret detection, and dependency vulnerability data. |
| Infrastructure | Docker + Docker Compose | Reproducible local development and deployment; scanners run in isolated workers. |

The stack was chosen so that every component is open source, runs locally, and can be reproduced on a standard laptop with Docker installed. No paid service and no proprietary scanner is required to run RiskScope.

## 4. Supported inputs

| Input | Support | Notes |
|---|---|---|
| Public GitHub repository | Planned (Phase 1) | Any public repository URL; the repository is cloned into an isolated scan workspace and deleted after the scan. |
| Private GitHub repository | Planned (Phase 1) | Only with the owner's explicit authorisation (GitHub OAuth / access token supplied by the owner). RiskScope never scans a private repository without that authorisation. |
| ZIP upload | Planned (Phase 1) | A ZIP archive of source code, subject to a documented size limit (to be fixed in Phase 1 — see `docs/SRS.md`). |
| Language / framework (initial) | Node.js / React | JavaScript and TypeScript projects are the initial supported target. |
| Language / framework (later) | Python, others | Additional languages are a stretch goal after the Node.js/React pipeline is working; they are not promised in the initial delivery. See `docs/ROADMAP.md`, Phase 6. |

## 5. Repository layout (planned)

This layout describes the structure the project will grow into. Directories that do not exist yet are marked as such; nothing below should be read as already implemented.

```text
riskscope/
├── README.md                 # This file
├── .gitignore
├── docs/                     # Design documentation (this phase)
│   ├── README.md             # Documentation index and reading order
│   ├── SRS.md                # Software Requirements Specification
│   ├── ARCHITECTURE.md       # System architecture
│   ├── DATABASE.md           # Database schema
│   ├── THREAT_MODEL.md       # Threat model and security design
│   └── ROADMAP.md            # Phased plan, Phase 0–Phase 6
├── research/                 # Research background and evaluation plan
│   ├── RESEARCH_GAP.md       # Literature survey and research gap
│   └── EVALUATION_PLAN.md    # How the finished system will be evaluated
├── frontend/                 # React + TypeScript + Tailwind CSS (Phase 1+)
├── backend/                  # Python FastAPI API (Phase 1+)
├── workers/                  # Celery scan workers: Semgrep, Gitleaks, OSV (Phase 2+)
├── docker-compose.yml        # Local development stack (Phase 1+)
└── uploads/                  # (Runtime only, git-ignored) ZIP uploads
```

## 6. Phase 0 status — what exists and what does not

| Item | Status in Phase 0 |
|---|---|
| Documentation (`docs/`, `research/`) | Being written in this phase. |
| Frontend, backend, workers, database | Not built. No code exists. |
| Docker Compose stack | Not built. No container has been started or verified. |
| Scanners (Semgrep, Gitleaks, OSV) | Not integrated. No scan has been run. |
| Tests | None written, none run, none passed. |
| Evaluation / benchmark results | Measured 2026-11-27 (n = 3 repos): RiskScope P 0.889 / R 1.000 / F1 0.941 on vuln-app; NDCG@10 0.9663 vs 0.9225 severity-only; median scan 9.04 s. H1/H3/H5 supported, H2/H4/H6 not supported. Full record in `research/RESULTS.md`. |

**Environment note on Docker:** Docker verification must happen on the user's laptop. This development VM cannot run containers — the sandbox blocks the namespaces containers need — so Docker is not claimed to work here. Phase 1 will verify `docker compose up` on the laptop and record the actual result.

## 7. How to read the documentation

Start with [`docs/README.md`](docs/README.md). It indexes every document, gives a one-line description of each, and sets out the reading order for a reviewer or examiner. The suggested order is:

1. `docs/README.md` — index and reading order.
2. `research/RESEARCH_GAP.md` — why this project, and what is missing in existing tools.
3. `docs/SRS.md` — what the system must do (functional and non-functional requirements).
4. `docs/ARCHITECTURE.md` — how the system is structured.
5. `docs/DATABASE.md` — what data is stored and how it relates.
6. `docs/THREAT_MODEL.md` — what can go wrong, and how the design defends against it.
7. `docs/ROADMAP.md` — the phased plan from here to evaluation.
8. `research/EVALUATION_PLAN.md` — how the finished system will be judged.

## 8. Next phase summary

**Phase 1 — Auth, ingest, database, Docker skeleton** (see `docs/ROADMAP.md`, §2) — **built and verified on this VM 2026-11-26** (`docs/PHASE1_REPORT.md`):

- User registration and login (JWT-based), with GitHub OAuth for authorised private-repository access.
- Repository intake: public GitHub URL clone, authorised private repository clone, and ZIP upload, each into an isolated workspace.
- PostgreSQL schema for users, repositories, scans, and findings (as specified in `docs/DATABASE.md`).
- Docker Compose stack (API, frontend, PostgreSQL, Redis, Celery worker).
  Laptop verification of `docker compose up` is **BYPASSED per user
  instruction 2026-11-26 night — code implemented, live flow not tested**;
  the ready-to-paste laptop prompt is in `docs/PHASE1_REPORT.md` §5.
- A minimal end-to-end path — submit a repository, see a scan record created — with no scanner output yet. *(Verified live: Hello-World scan fails with the exact FR-11 message; a Node ZIP scan ends `partial` with "Ingest complete; scanners not yet implemented (Phase 2)".)*

Phase 1 exit criteria, tests, and risks are defined in `docs/ROADMAP.md`. No phase is claimed complete without test evidence, as stated in the roadmap's completion rule.

## 9. Decisions still open

No open decision is left as a bare placeholder. Each undecided item is recorded with its owner and the date by which it will be decided, in the document that owns it (primarily `docs/SRS.md` and `docs/ROADMAP.md`). D-01 (JWT 15 min / refresh 7 days) and D-02 (ZIP 200 MB / clone 500 MB) were **adopted pending confirmation** on 2026-11-26 (confirm by 2026-12-03); the scoring weights and benchmark set are decided in Phases 3 and 5 respectively.

## 10. Author and context

- **Author:** Abhay Kumar — B.Tech (Computer Science and Engineering), final year.
- **Project type:** Final-year cybersecurity project.
- **Repository:** RiskScope (this repository).
