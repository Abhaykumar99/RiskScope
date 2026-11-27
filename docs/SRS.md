# Software Requirements Specification — RiskScope

**Project:** RiskScope — Intelligent GitHub Repository Security Analysis and Vulnerability Prioritization Platform
**Document:** Software Requirements Specification (SRS)
**Version:** 0.1
**Date:** 2026-11-26
**Status:** Draft — Phase 0 (documentation only)
**Author:** Abhay Kumar (B.Tech, Computer Science & Engineering — Final Year Project)
**Reviewers:** Project Guide (to be named), Departmental Review Panel

> **Phase 0 note:** This document specifies what RiskScope *shall* do. No application code has been written, no scan has been run, and no integration has been tested as part of this phase. Any statement in this SRS about a tool, API, or behaviour is a *requirement*, not a claim of existing functionality.

---

## Document Control

| Field | Value |
|---|---|
| Document title | Software Requirements Specification — RiskScope |
| Version | 0.1 |
| Date | 2026-11-26 |
| Status | Draft — Phase 0 |
| Author | Abhay Kumar |
| Classification | Academic — final-year project documentation |
| Related documents | [ARCHITECTURE.md](ARCHITECTURE.md) · [DATABASE.md](DATABASE.md) · [THREAT_MODEL.md](THREAT_MODEL.md) · [ROADMAP.md](ROADMAP.md) · [EVALUATION_PLAN.md](../research/EVALUATION_PLAN.md) |

### Revision History

| Version | Date | Author | Change |
|---|---|---|---|
| 0.1 | 2026-11-26 | Abhay Kumar | Initial draft — Phase 0 documentation |

### Approval

| Role | Name | Signature / Date |
|---|---|---|
| Author | Abhay Kumar | — |
| Project Guide | *To be named* | — |
| Review Panel | *To be named* | — |

### Open Decisions (no placeholders — each undecided item names its owner and decision date)

| ID | Decision | Owner | Decide by |
|---|---|---|---|
| D-01 | JWT access-token lifetime (proposed: 15 min) and refresh-token lifetime (proposed: 7 days, rotating) | Abhay Kumar | 2026-12-03 | **ADOPTED-PENDING-CONFIRMATION (2026-11-26):** access 15 min, refresh 7 days rotating — implemented in `backend/app/config.py`; owner to confirm by 2026-12-03 |
| D-02 | Maximum repository size accepted for ingestion (proposed: 500 MB clone / 200 MB ZIP) | Abhay Kumar | 2026-12-03 | **ADOPTED-PENDING-CONFIRMATION (2026-11-26):** ZIP 200 MB / clone 500 MB — implemented (`MAX_UPLOAD_MB=200`, `MAX_CLONE_MB=500`); owner to confirm by 2026-12-03 |
| D-03 | Maximum concurrent scans per user on the free tier (proposed: 2) | Abhay Kumar | 2026-12-10 | **ADOPTED-PENDING-CONFIRMATION (2026-11-26):** 2 — implemented (`MAX_CONCURRENT_SCANS_PER_USER=2`); owner to confirm by 2026-12-10 |
| D-04 | PDF report branding and whether the guide's name/logo appear on the cover page | Project Guide | 2026-12-10 |
| D-05 | Data-retention period for completed scan artefacts (proposed: 90 days) | Abhay Kumar | 2026-12-17 | **ADOPTED-PENDING-CONFIRMATION (2026-11-26):** 90 days — implemented (`REPORT_RETENTION_DAYS=90`, nightly `purge_old_reports`); owner to confirm by 2026-12-17 |
| D-06 | Whether the evaluation dataset is drawn from public repos only or includes seeded vulnerable repos | Abhay Kumar + Project Guide | 2026-12-17 |

---

## Table of Contents

1. [Introduction](#1-introduction)
2. [Overall Description](#2-overall-description)
3. [Functional Requirements](#3-functional-requirements)
4. [Non-Functional Requirements](#4-non-functional-requirements)
5. [Constraints](#5-constraints)
6. [External Interfaces](#6-external-interfaces)
7. [Use Cases](#7-use-cases)
8. [User Stories](#8-user-stories)
9. [Traceability and Appendices](#9-traceability-and-appendices)

---

## 1. Introduction

### 1.1 Purpose

This Software Requirements Specification defines the complete functional and non-functional requirements for RiskScope, a web platform that analyses GitHub repositories for security vulnerabilities and prioritises the findings so developers fix the riskiest issues first.

The intended readers are:

- **Abhay Kumar** (author/developer) — implements the system against this specification.
- **Project Guide** — reviews scope, feasibility, and academic rigour.
- **Departmental Review Panel** — evaluates the project against B.Tech final-year standards.
- **Future maintainers** — use this document as the authoritative record of intended behaviour.

### 1.2 Scope

RiskScope is a web application that:

1. Ingests source code from **public GitHub repositories**, **explicitly authorised private GitHub repositories**, or **ZIP file uploads**.
2. Runs static analysis with **Semgrep** (SAST), dependency vulnerability lookup against the **OSV API**, and secret detection with **Gitleaks**.
3. Analyses repository configuration (CI, dependency manifests, lockfiles, Dockerfiles where present) for misconfigurations.
4. Correlates evidence across engines, performs reachability-aware analysis, and produces a **transparent, explainable risk score** for every finding.
5. Presents results in a dashboard and findings explorer, and exports them as **PDF and JSON reports**.
6. Enforces **role-based access control (RBAC)** and records every security-relevant action in an **audit log**.

**In scope for the initial release (v1.0):** Node.js / React projects only (JavaScript and TypeScript codebases, `package.json` / `package-lock.json` / `yarn.lock` / `pnpm-lock.yaml`).

**Out of scope for v1.0:**

- Other languages and ecosystems (Python, Java, Go, etc.) — see [ROADMAP.md](ROADMAP.md).
- Dynamic analysis (DAST) and interactive analysis (IAST).
- Automatic remediation or automatic pull-request creation — RiskScope reports and prioritises; it never modifies the user's repository.
- Execution of repository code under any circumstances (see Constraint C-01).
- Scanning of repositories the user does not own or has not been explicitly authorised to scan (see §1.5 and Constraint C-06).

### 1.3 Definitions, Acronyms, and Abbreviations

| Term | Definition |
|---|---|
| SAST | Static Application Security Testing — analysis of source code without executing it. |
| OSV | Open Source Vulnerabilities — Google's vulnerability database and API (`osv.dev`), queried by package name + version. |
| CVE | Common Vulnerabilities and Exposures — a public identifier for a known vulnerability. |
| CVSS | Common Vulnerability Scoring System — a standard severity score from 0.0 (none) to 10.0 (critical). |
| CWE | Common Weakness Enumeration — a taxonomy of software weakness types. |
| SARIF | Static Analysis Results Interchange Format — a standard JSON format for static-analysis results. |
| Reachability | Whether a vulnerable dependency or code path is actually exercised by the application's code (imported, called, reachable from an entry point), as opposed to merely present in the dependency tree. |
| Evidence correlation | Combining outputs from multiple engines (e.g. Semgrep + OSV + Gitleaks) that point at the same file, line, or dependency into a single finding with combined evidence. |
| RBAC | Role-Based Access Control — permissions granted by role (Admin, Analyst, Viewer) rather than per-user. |
| JWT | JSON Web Token — signed token used for authenticated API sessions. |
| OAuth | Open authorisation protocol used for "Sign in with GitHub" and for authorising private-repo access. |
| SSRF | Server-Side Request Forgery — an attack in which the server is tricked into making requests to internal or unintended destinations. |
| SBOM | Software Bill of Materials — an inventory of the components in a codebase. |
| Celery | Distributed task queue used for asynchronous scan jobs. |
| Redis | In-memory store used as Celery broker/result backend and cache. |
| E2E | End-to-end (test). |

### 1.4 References

| # | Reference |
|---|---|
| R-01 | RiskScope [ARCHITECTURE.md](ARCHITECTURE.md) — system architecture, component diagram, data flow |
| R-02 | RiskScope [DATABASE.md](DATABASE.md) — data model, schema, retention |
| R-03 | RiskScope [THREAT_MODEL.md](THREAT_MODEL.md) — threat model, STRIDE analysis, mitigations |
| R-04 | RiskScope [ROADMAP.md](ROADMAP.md) — phased delivery plan |
| R-05 | RiskScope [EVALUATION_PLAN.md](../research/EVALUATION_PLAN.md) — evaluation methodology, datasets, metrics |
| R-06 | Semgrep documentation — `https://semgrep.dev/docs/` |
| R-07 | OSV API documentation — `https://ossf.github.io/osv-schema/` and `https://osv.dev/` |
| R-08 | Gitleaks documentation — `https://github.com/gitleaks/gitleaks` |
| R-09 | OWASP Top 10 (2021) — `https://owasp.org/Top10/` |
| R-10 | GitHub REST API documentation — `https://docs.github.com/en/rest` |

### 1.5 Conventions

- **"Shall"** denotes a mandatory requirement. **"Should"** denotes a recommended requirement. **"May"** denotes an optional capability.
- Requirement identifiers are stable: **FR-NN** (functional), **NFR-NN** (non-functional), **C-NN** (constraint), **UC-NN** (use case), **US-NN** (user story).
- Priorities: **Must** = required for v1.0 acceptance; **Should** = required unless a documented trade-off is approved by the Project Guide; **Could** = desirable, deferred if time does not permit.
- Severity bands used throughout this document follow CVSS v3.1: Critical 9.0–10.0, High 7.0–8.9, Medium 4.0–6.9, Low 0.1–3.9, None 0.0.

---

## 2. Overall Description

### 2.1 Product Perspective

RiskScope is a new, self-contained web platform. It is not a plugin for an existing product. It integrates with external services only as a client: the GitHub REST API (repository metadata and authorised cloning), the OSV API (vulnerability lookup), and the user's own browser. Scanning engines (Semgrep, Gitleaks) run as isolated subprocesses inside the platform's own worker tier — never on the user's machine and never inside the user's repository.

The system consists of four tiers (detailed in [ARCHITECTURE.md](ARCHITECTURE.md)):

1. **Frontend** — React + TypeScript + Tailwind CSS single-page application.
2. **API** — Python FastAPI service; the only component that talks to the database directly.
3. **Workers** — Celery workers (backed by Redis) that perform cloning, scanning, correlation, and scoring in isolated sandboxes.
4. **Data** — PostgreSQL for application data (users, repos, scans, findings, audit log); object/temporary storage for scan artefacts.

### 2.2 Product Functions (summary)

| # | Function | Summary |
|---|---|---|
| F-1 | Authentication | Email/password sign-up and sign-in; GitHub OAuth sign-in; JWT sessions. |
| F-2 | Repository ingestion | Public GitHub repos, explicitly authorised private repos, ZIP uploads. |
| F-3 | Static analysis | Semgrep SAST over JavaScript/TypeScript source. |
| F-4 | Dependency scanning | OSV API lookup of every direct and transitive dependency in the lockfile. |
| F-5 | Secret detection | Gitleaks scan of the full repository history and working tree. |
| F-6 | Configuration analysis | Checks on manifests, CI configuration, Dockerfiles, and exposed secrets in config. |
| F-7 | Correlation & reachability | Merge duplicate evidence; determine whether a vulnerable dependency is reachable from application code. |
| F-8 | Risk prioritisation | Transparent weighted risk score, with every input visible on the finding. |
| F-9 | Presentation | Dashboard, findings explorer with filters, per-finding detail with evidence and fix guidance. |
| F-10 | Reporting | PDF and JSON export of scan results. |
| F-11 | Administration | RBAC, audit log, user and scan management. |

### 2.3 User Classes and Characteristics

| User class | Description | Technical level |
|---|---|---|
| **Developer** | Scans their own repositories; triages findings; exports reports. Primary user. | Comfortable with Git, npm, GitHub. |
| **Security Analyst** | Reviews findings across many repos; verifies severity; marks false positives. | Security-literate; knows CVSS/CWE. |
| **Team Lead / Viewer** | Reads dashboards and reports; does not run scans or change triage state. | Non-technical to semi-technical. |
| **Admin** | Manages users, roles, system settings, audit log review. | Technical; trusted operator. |

All user classes access the system through a web browser. No user class is expected to use a command-line interface.

### 2.4 Operating Environment

| Component | Environment |
|---|---|
| Frontend | Modern evergreen browser (Chrome, Firefox, Edge, Safari — latest two major versions). |
| Backend API | Python 3.12+, FastAPI, deployed via Docker. |
| Workers | Same container image as the API plus Semgrep and Gitleaks binaries; network egress restricted (see C-03). |
| Database | PostgreSQL 16+. |
| Queue / cache | Redis 7+. |
| Deployment | Docker Compose for development and single-host evaluation; containerised services only. |

### 2.5 Design and Implementation Constraints (summary)

The binding constraints are specified in full in §5. In brief: untrusted repository code is **never executed**; scans run in **isolated, resource-limited sandboxes**; all outbound requests are **allow-listed** (SSRF prevention); archives are **validated before extraction**; credentials are **never logged or stored in plaintext**. These constraints are non-negotiable and take precedence over any functional requirement.

### 2.6 Assumptions and Dependencies

| ID | Assumption / Dependency | If false |
|---|---|---|
| A-01 | The user owns, or has explicit authorisation for, every repository they submit. | Scanning is refused (see FR-08, C-06). |
| A-02 | GitHub REST API and OSV API are reachable from the deployment host at scan time. | Scans queue and retry with back-off; dependency results degrade to "unknown" and are labelled as such (FR-31). |
| A-03 | Semgrep and Gitleaks are available in the worker image at the pinned versions recorded in [ARCHITECTURE.md](ARCHITECTURE.md). | A scan depending on a missing engine fails closed with a clear error; it never reports "0 findings" silently. |
| A-04 | Node.js/React projects are identifiable by `package.json` at the repository root (or in a declared subdirectory). | The repository is rejected at ingestion with a clear message, not scanned as an unknown stack. |
| A-05 | A single-host Docker Compose deployment is sufficient for the final-year evaluation. | Horizontal scaling is deferred; see [ROADMAP.md](ROADMAP.md). |

---

## 3. Functional Requirements

Each requirement states its priority and acceptance criteria. Acceptance criteria are written as observable, testable behaviour. No requirement in this section asserts that any implementation, scan, or test has already been performed.

### 3.1 Authentication and Session Management

| ID | Requirement | Priority |
|---|---|---|
| FR-01 | The system shall allow a user to register with an email address and a password, and shall send a verification link to that email before the account becomes active. | Must |
| FR-02 | The system shall enforce a password policy: minimum 10 characters, at least one uppercase letter, one lowercase letter, one digit, and one special character; passwords shall be stored only as Argon2id hashes (never plaintext, never reversible encryption). | Must |
| FR-03 | The system shall allow sign-in with email and password, and shall rate-limit failed attempts (5 failures per account per 15 minutes, then temporary lockout) with a generic error message that does not reveal whether the email exists. | Must |
| FR-04 | The system shall support "Sign in with GitHub" via GitHub OAuth (Authorization Code flow with PKCE); on first OAuth sign-in the system shall create a linked account, and on later sign-ins shall match by GitHub user ID, not by email alone. | Must |
| FR-05 | The system shall issue JWT access tokens (proposed lifetime 15 min — see D-01) and rotating refresh tokens (proposed lifetime 7 days — see D-01) stored as HttpOnly, Secure, SameSite=Lax cookies; refresh-token reuse shall invalidate the whole token family. | Must |
| FR-06 | The system shall allow a signed-in user to sign out, which shall revoke the refresh token immediately; the system shall allow a user to view and revoke all active sessions from their account settings. | Should |
| FR-07 | The system shall support password reset via a single-use, time-limited (1 hour) emailed token; the reset token shall be stored only as a hash. | Must |

**Acceptance criteria — §3.1:** A new account cannot sign in before email verification; a wrong password five times in 15 minutes triggers lockout and the error message is identical for existing and non-existing emails; GitHub OAuth sign-in creates exactly one account per GitHub user ID; a revoked refresh token cannot be used to obtain a new access token; no password or token value appears in any log.

### 3.2 Repository Ingestion

| ID | Requirement | Priority |
|---|---|---|
| FR-08 | The system shall allow a user to submit a **public** GitHub repository by URL (`https://github.com/<owner>/<repo>`); the system shall validate the URL format, confirm the repository exists and is public via the GitHub API, and reject URLs pointing to any other host. | Must |
| FR-09 | The system shall allow a user to submit a **private** GitHub repository only after explicit authorisation: the user shall connect their GitHub account via OAuth with the minimum `repo` scope, and shall select the specific repository from a list of repositories they can access; the OAuth token shall be encrypted at rest and used only to clone that repository. | Must |
| FR-10 | The system shall allow a user to upload a repository as a **ZIP archive** (proposed limits: 200 MB, see D-02); the archive shall be validated before extraction (see C-04) and rejected if it contains path traversal, absolute paths, symlinks, or excessive compression ratios. | Must |
| FR-11 | The system shall, at ingestion, verify that the repository is a Node.js/React project by locating a `package.json` at the root or in a user-declared subdirectory; if none is found the ingestion shall be rejected with a clear message ("No package.json found — only Node.js/React projects are supported in v1.0"). | Must |
| FR-12 | The system shall record, for every ingestion, the source type (public GitHub / authorised private GitHub / ZIP), the repository identifier or upload filename, the commit SHA (for Git sources) or archive checksum (for ZIP), the submitting user, and the timestamp; this record shall be immutable. | Must |
| FR-13 | The system shall deduplicate: submitting the same repository at the same commit SHA while a scan is queued or running shall return the existing scan instead of creating a duplicate job. | Should |
| FR-14 | The system shall enforce per-user ingestion limits (proposed: 2 concurrent scans — see D-03) and shall queue further submissions with a visible queue position. | Should |

**Acceptance criteria — §3.2:** A malformed or non-GitHub URL is rejected with a specific error; a private repository submitted without OAuth authorisation is rejected; a ZIP containing a `../` entry is rejected before any file is written; a non-Node repository is rejected with the exact message in FR-11; re-submitting an identical commit returns the existing scan ID.

### 3.3 Scanning Engines

| ID | Requirement | Priority |
|---|---|---|
| FR-15 | The system shall run **Semgrep** SAST over the repository's JavaScript/TypeScript source, using the pinned rulesets recorded in [ARCHITECTURE.md](ARCHITECTURE.md); Semgrep output shall be captured as SARIF/JSON and stored with the scan. | Must |
| FR-16 | The system shall build an SBOM from the project's lockfile (`package-lock.json`, `yarn.lock`, or `pnpm-lock.yaml`; `package.json` alone if no lockfile exists) and query the **OSV API** for every direct and transitive dependency (name + exact version). | Must |
| FR-17 | The system shall run **Gitleaks** over the repository working tree and full Git history (for Git sources) or the extracted archive (for ZIP uploads), and shall record every detected secret with file, line, rule ID, and a redacted preview (first 4 characters only). | Must |
| FR-18 | The system shall perform **configuration analysis** on: `package.json` scripts and dependency versions; CI configuration (`.github/workflows/*`); Dockerfiles (if present); and `.env` / config files committed to the repository — checking for, at minimum: known-dangerous scripts, unpinned or wildcard dependency versions, `npm install` with `--force`/`--legacy-peer-deps` in CI, Docker images using `latest` or running as root, and committed credentials or tokens. | Must |
| FR-19 | The system shall record, for every engine run, the engine name and version, ruleset version, start/end timestamps, exit code, and whether the run completed, timed out, or errored; an engine failure shall mark the scan as "partial" and label exactly which results are missing — it shall never silently report zero findings. | Must |
| FR-20 | The system shall enforce a per-scan timeout (proposed: 30 minutes) and per-scan resource limits (CPU, memory, disk) in the worker sandbox; a timed-out scan shall be marked "timed out" and its partial results retained and labelled. | Must |

**Acceptance criteria — §3.3:** A repository with a known-vulnerable dependency (per OSV) produces a dependency finding naming the package, installed version, fixed version, and CVE/OSV ID; a repository containing a committed AWS-style key is flagged by Gitleaks with the secret redacted; a Dockerfile using `FROM node:latest` and `USER root` produces configuration findings; killing an engine mid-run marks the scan "partial", never "complete".

### 3.4 Evidence Correlation and Reachability

| ID | Requirement | Priority |
|---|---|---|
| FR-21 | The system shall **correlate evidence**: findings from different engines that refer to the same file and line, or the same package and vulnerability, shall be merged into a single finding carrying the combined evidence list (each item labelled with its source engine and rule ID). | Must |
| FR-22 | The system shall deduplicate identical findings within a single scan (same rule, file, line, and package/version) so each unique issue appears exactly once. | Must |
| FR-23 | The system shall perform **reachability analysis** for dependency vulnerabilities: for each vulnerable package, it shall determine whether the package is (a) directly imported/required by application source, (b) reachable transitively through another dependency, or (c) not referenced by any application source (dev-only or unused). The method is static import/require graph analysis over the source tree plus lockfile graph traversal — no code is executed. | Must |
| FR-24 | The system shall perform **reachability analysis** for SAST findings: for each Semgrep finding, it shall record whether the vulnerable sink is reachable from an entry point (exported function, route handler, CLI entry) or is in dead/unexported code, using static call-graph approximation. | Should |
| FR-25 | Every finding shall carry a **reachability label** — `reachable`, `possibly-reachable`, or `unreachable` — and the evidence supporting that label (e.g. the import chain from an entry point to the vulnerable package). | Must |

**Acceptance criteria — §3.4:** Two engines flagging the same line produce one finding with two evidence items; a vulnerable package that is imported by `src/index.js` is labelled `reachable` with the import chain shown; a vulnerable package present only in `devDependencies` and never imported is labelled `unreachable`; the same vulnerability reported twice by one engine appears once.

### 3.5 Transparent Risk Prioritisation

RiskScope's core differentiator is that prioritisation is **fully transparent: no black box**. Every finding displays its score, the formula, and every input value that produced it. A user must be able to recompute any score by hand from the displayed inputs.

**Risk score formula (v1.0):**

```
Risk Score = 0.35 × Severity + 0.20 × Reachability + 0.15 × Exploitability
           + 0.15 × Exposure + 0.15 × Confidence
```

Each input is normalised to a 0–10 scale. The weights sum to 1.00. The resulting score is on a 0–10 scale and maps to bands: Critical 9.0–10.0, High 7.0–8.9, Medium 4.0–6.9, Low 0.1–3.9.

| Input | Scale (0–10) | Source / derivation |
|---|---|---|
| **Severity** | CVSS v3.1 base score (0.0–10.0) from OSV/NVD where available; for Semgrep/Gitleaks findings without a CVE, the mapped severity from the rule's severity (Critical=9.0, High=7.5, Medium=5.0, Low=2.5) | OSV API response, NVD data, or rule metadata |
| **Reachability** | `reachable` = 10, `possibly-reachable` = 5, `unreachable` = 1 | FR-23 / FR-24 reachability label |
| **Exploitability** | 10 if a public exploit is known (e.g. EPSS ≥ 0.5 or a published PoC referenced in the advisory); 7 if the vulnerability is remotely triggerable with no authentication; 4 if authentication or a specific precondition is required; 1 if exploitation requires local access and user interaction | Advisory metadata; EPSS score where available |
| **Exposure** | 10 if the vulnerable code/package is in a production dependency or an internet-facing route; 7 if in production code not directly exposed; 4 if in a build/dev path; 1 if in test code or unused code | Dependency scope (`dependencies` vs `devDependencies`), route/entry-point analysis |
| **Confidence** | 10 if two or more independent engines corroborate the finding; 7 if one engine with a high-precision rule; 4 if one engine with a medium-precision rule; 1 if the finding is heuristic or likely a false positive | Evidence correlation (FR-21) |

Worked example (to be shown in the UI as a "How is this scored?" panel):

> Finding: `lodash` 4.17.20, CVE-2020-8203 (prototype pollution), CVSS 7.4, imported by `src/utils.js`, production dependency, no known public exploit, single engine (OSV).
> Severity 7.4 × 0.35 = 2.59; Reachability 10 × 0.20 = 2.00; Exploitability 4 × 0.15 = 0.60; Exposure 10 × 0.15 = 1.50; Confidence 7 × 0.15 = 1.05.
> **Risk Score = 7.74 → High.**

| ID | Requirement | Priority |
|---|---|---|
| FR-26 | The system shall compute a risk score for every finding using the formula in §3.5, with the weights and input definitions exactly as specified; the formula version shall be stored with every score. | Must |
| FR-27 | The system shall display, on every finding, the risk score, the band, the formula, and the value of each of the five inputs with its source — sufficient for a user to recompute the score by hand. | Must |
| FR-28 | The system shall allow an Analyst or Admin to override a finding's risk score or severity, recording the override, the reason, the user, and the timestamp; the original computed score shall remain visible alongside the override. | Should |
| FR-29 | The system shall sort findings by risk score (descending) by default in every list view, and shall allow sorting by severity, by date, and by engine. | Must |
| FR-30 | The system shall recompute risk scores if the formula weights change in a later version, versioning the formula and re-scoring existing findings on demand (never silently). | Could |

**Acceptance criteria — §3.5:** The worked example above recomputes to 7.74 from the displayed inputs; changing a finding's reachability label from `reachable` to `unreachable` lowers its score by exactly 1.8 points (0.20 × 9); an overridden score shows both the original and the override with author and reason.

### 3.6 Dashboard and Findings Explorer

| ID | Requirement | Priority |
|---|---|---|
| FR-31 | The system shall provide a **dashboard** showing: total repositories scanned, total findings by severity band, risk-score distribution, top 10 riskiest findings, scan history (status, duration, date), and the health/status of the most recent scan per repository. If an external service (OSV, GitHub) was unavailable during a scan, the dashboard shall show a visible "degraded" indicator naming the service. | Must |
| FR-32 | The system shall provide a **findings explorer** listing all findings for a repository/scan with filters for severity band, risk-score range, engine (Semgrep/OSV/Gitleaks/config), status (open, confirmed, false positive, fixed), reachability label, and package/file search. | Must |
| FR-33 | The system shall provide a **finding detail view** showing: title, description, severity, CVSS/CWE/CVE identifiers, affected file and line (with code snippet, read-only), the evidence list, the reachability chain, the full risk-score breakdown (§3.5), and fix guidance (fixed version, or a remediation suggestion for SAST/config findings). | Must |
| FR-34 | The system shall allow an Analyst or Admin to change a finding's triage status (open → confirmed / false positive / fixed) with an optional comment; every status change shall be written to the audit log. | Must |
| FR-35 | The system shall provide a **scan detail view** showing: repository, commit SHA, scan status and timeline, per-engine results summary, duration, and the full scan log (engine output, truncated to a sane limit, with secrets redacted). | Must |
| FR-36 | The system shall update scan status in the UI without a full page reload (polling at most every 5 seconds, or server-sent events) while a scan is queued or running. | Should |

**Acceptance criteria — §3.6:** Filtering the explorer to "Critical + reachable" returns exactly the matching findings; opening a finding shows all five risk inputs; changing a finding's status to "false positive" removes it from the default open list and creates an audit entry.

### 3.7 Reports

| ID | Requirement | Priority |
|---|---|---|
| FR-37 | The system shall generate a **PDF report** for a completed scan containing: cover page (repository, commit SHA, scan date, generated by), executive summary (finding counts by severity, top 5 risks), full findings table (title, severity, risk score, file, status), per-finding detail with risk breakdown and fix guidance, and a methodology section naming the engines, rulesets, and formula version. | Must |
| FR-38 | The system shall generate a **JSON report** for a completed scan containing the full structured result: scan metadata, SBOM, every finding with all fields from FR-33, and the risk formula version — machine-readable for further tooling. | Must |
| FR-39 | Report generation shall be asynchronous (queued job) for scans with more than 100 findings; the user shall be notified in-app when the report is ready for download. | Should |
| FR-40 | Generated reports shall be retained for download for the retention period (proposed: 90 days — see D-05), after which they are deleted and the deletion is logged. | Should |

**Acceptance criteria — §3.7:** A PDF report for a scan with 3 findings lists exactly those 3 findings with matching scores; the JSON report validates as JSON and contains the same finding count as the explorer; a report generated after a score override reflects the override and notes the original score.

### 3.8 Role-Based Access Control and Audit Log

| ID | Requirement | Priority |
|---|---|---|
| FR-41 | The system shall define three roles — **Admin** (full access, user/role management, system settings), **Analyst** (run scans, triage findings, override scores, export reports), **Viewer** (read-only: view dashboards, findings, reports). | Must |
| FR-42 | The system shall enforce RBAC on every API endpoint: a Viewer attempting to start a scan or change a finding's status shall receive HTTP 403; the frontend shall also hide actions the user's role cannot perform (defence in depth — the API check is authoritative). | Must |
| FR-43 | The system shall allow an Admin to assign and revoke roles, and to deactivate a user account; deactivation shall immediately revoke that user's sessions. | Must |
| FR-44 | The system shall maintain an **append-only audit log** recording, for every security-relevant action: timestamp, actor (user ID), action type, target resource, and outcome. Recorded actions shall include at minimum: sign-in/sign-out, failed sign-in, role changes, repository submissions, scan start/complete/fail, finding status changes, score overrides, report downloads, and admin actions. | Must |
| FR-45 | The system shall allow an Admin to view and filter the audit log (by actor, action type, date range); audit log entries shall be immutable — no API shall permit editing or deleting them. | Must |
| FR-46 | The system shall record audit events for unauthenticated attempts too (e.g. failed sign-in, unauthorised endpoint access) with the source IP address. | Should |

**Acceptance criteria — §3.8:** A Viewer receives 403 when calling the scan-start endpoint directly; an Admin can promote a Viewer to Analyst and the change appears in the audit log; an attempt to delete an audit entry via the API fails; deactivating a user invalidates their active session within 60 seconds.

### 3.9 Scan Lifecycle and Notifications

| ID | Requirement | Priority |
|---|---|---|
| FR-47 | The system shall model a scan's lifecycle as: `queued → cloning → scanning → correlating → scoring → complete`, with terminal failure states `failed`, `timed-out`, and `partial`; the current state and its timestamp shall be visible at all times. | Must |
| FR-48 | The system shall notify the submitting user in-app when a scan completes or fails; email notification of scan completion shall be optional and off by default. | Should |
| FR-49 | The system shall allow the owner (or an Admin) to delete a scan and its artefacts; deletion shall be recorded in the audit log and shall cascade to the scan's findings and reports. | Should |

**Acceptance criteria — §3.9:** A scan progresses through the states in order and never reports "complete" while an engine is still running; a failed scan shows the failure reason to the user.

---

## 4. Non-Functional Requirements

| ID | Requirement | Priority |
|---|---|---|
| NFR-01 | **Authentication security:** All authentication shall use the mechanisms in FR-02–FR-07; session cookies shall be HttpOnly, Secure, SameSite=Lax; the API shall reject requests without a valid token with HTTP 401. | Must |
| NFR-02 | **Transport security:** All traffic between browser and server shall use TLS 1.2 or higher; the application shall send `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, and `X-Frame-Options: DENY` headers. | Must |
| NFR-03 | **Credential handling:** GitHub OAuth tokens shall be encrypted at rest (AES-256-GCM with a key from the environment, never committed); no credential, token, or detected secret shall ever be written to application logs, scan logs, or error messages. | Must |
| NFR-04 | **Input validation:** Every API input shall be validated server-side (types, lengths, allowed values) before processing; invalid input shall be rejected with HTTP 422 and a specific error, never processed partially. | Must |
| NFR-05 | **Scan performance:** For a repository of up to 10,000 lines of JavaScript/TypeScript with up to 500 dependencies, a complete scan (all three engines + correlation + scoring) shall finish within 10 minutes on the reference single-host deployment. | Must |
| NFR-06 | **API responsiveness:** The 95th percentile response time for read endpoints (dashboard, findings list) shall be under 500 ms with up to 10,000 findings in the database; write endpoints under 1 s excluding scan execution. | Should |
| NFR-07 | **Concurrency:** The system shall support at least 10 concurrent signed-in users and at least 2 concurrent scans (see D-03) without degradation of the dashboard or API. | Should |
| NFR-08 | **Scalability:** The architecture shall allow additional Celery workers to be added without code changes, and the API tier shall be stateless (all session state in the database/Redis). | Should |
| NFR-09 | **Availability / reliability:** A single engine failure shall not fail the whole scan — the scan completes as "partial" with the failure labelled (FR-19); a worker crash shall re-queue the job exactly once before marking it failed. | Must |
| NFR-10 | **Data durability:** PostgreSQL data shall survive container restarts (persistent volume); a failed report-generation job shall be retryable from the UI. | Must |
| NFR-11 | **Usability — learnability:** A first-time Developer user shall be able to submit a public repository and view its findings within 5 minutes of signing in, without reading documentation, guided by inline hints and empty-state text. | Must |
| NFR-12 | **Usability — accessibility:** The frontend shall meet WCAG 2.1 AA for contrast and keyboard navigation on the dashboard, findings explorer, and finding detail views; all interactive elements shall be reachable and operable by keyboard. | Should |
| NFR-13 | **Usability — responsiveness:** The dashboard and findings explorer shall be usable at viewport widths from 360 px (mobile) to 1920 px (desktop) without horizontal scrolling of primary content. | Should |
| NFR-14 | **Maintainability:** The codebase shall be organised by the layering in [ARCHITECTURE.md](ARCHITECTURE.md); the frontend and API shall each have automated test suites with a minimum of 70% line coverage on business logic (scoring, correlation, RBAC); every engine integration shall be behind an interface so a new engine can be added without changing the scan orchestrator. | Must |
| NFR-15 | **Observability:** The API and workers shall emit structured logs (JSON) with a correlation ID per scan; errors shall be logged with stack traces server-side only (never returned to the client); a health endpoint (`GET /health`) shall report the status of the API, database, Redis, and each engine binary. | Should |
| NFR-16 | **Portability:** The entire system shall run from `docker compose up` on a single host with no manual steps beyond providing environment variables from the documented `.env.example`; no host-installed language runtimes shall be required. | Must |

---

## 5. Constraints

Constraints are binding. Where a constraint conflicts with a functional requirement, the constraint wins.

| ID | Constraint | Rationale |
|---|---|---|
| C-01 | **Never execute untrusted repository code.** No `npm install` scripts, no `postinstall` hooks, no test commands, no build steps, and no execution of any file from a submitted repository shall ever run. Dependency analysis reads lockfiles and manifests as data only. | A submitted repository is attacker-controlled input; executing it would give an attacker code execution on the platform. |
| C-02 | **Isolated scanning.** Every scan shall run in a dedicated sandbox (separate container or equivalent isolation) with no access to the host filesystem, the database credentials, other scans' data, or the internal network; the sandbox shall be destroyed after the scan and its temporary files wiped. | Prevents a malicious repository from escaping the scan or reading other users' data. |
| C-03 | **SSRF prevention.** All outbound HTTP requests made by the platform shall go through an allow-list of hosts (`github.com`, `api.github.com`, `osv-vulnerabilities.appspot.com` / the OSV API host, and the configured mail provider); requests to private IP ranges (RFC 1918, loopback, link-local, metadata endpoints such as `169.254.169.254`) shall be blocked at the HTTP client and at the egress layer; repository URLs shall never be fetched as arbitrary URLs. | Prevents a crafted repository URL from making the server probe internal services. |
| C-04 | **Archive-attack prevention.** ZIP uploads shall be validated before extraction: reject path traversal (`..`, absolute paths), symlinks/hardlinks, entries with a compression ratio above 100:1 (zip-bomb detection), archives with more than 10,000 entries, and total extracted size above the configured limit; extraction shall be to a fresh, empty, size-limited directory. | Prevents zip-slip, zip-bomb, and symlink attacks from a malicious upload. |
| C-05 | **Credential-leakage prevention.** Detected secrets shall be stored and displayed only in redacted form (first 4 characters + remainder masked); full secret values shall never be stored in the database, never appear in logs, reports, or API responses, and never be sent to any third-party service (including OSV and GitHub). | The platform handles live credentials; leaking them would compound the vulnerability it exists to report. |
| C-06 | **Authorisation for private repositories.** A private repository shall be cloned only with an OAuth token granted by a user who has access to that repository, and only for the specific repository selected; the platform shall never attempt to access a private repository by guessing URLs or by reusing another user's token. | Scanning a private repository without authorisation is unauthorised access. |
| C-07 | **Data minimisation.** The platform shall store only what is needed for the scan result: source files are kept only for the duration of the scan and then deleted; only findings, metadata, and redacted evidence are retained. | Limits the impact of a data breach and respects repository owners' code. |
| C-08 | **No modification of user repositories.** RiskScope shall never push, commit, open a pull request, or otherwise write to a user's GitHub repository. | The platform is read-only with respect to user code. |
| C-09 | **Technology stack.** The implementation shall use React + TypeScript + Tailwind CSS (frontend), Python FastAPI (API), PostgreSQL, Celery + Redis, Docker, Semgrep, Gitleaks, and the OSV API — the stack named in the project brief. Substitution of any component requires Project Guide approval. | Keeps the project within the approved, evaluable scope. |
| C-10 | **Single-language scope (v1.0).** Only Node.js/React projects shall be accepted for scanning in v1.0; other ecosystems are explicitly rejected at ingestion (FR-11), not partially scanned. | Prevents misleading partial results for unsupported stacks. |

---

## 6. External Interfaces

### 6.1 User Interface

- A responsive web application (React SPA). Primary views: sign-in/sign-up, dashboard, repository submission, scan detail, findings explorer, finding detail, reports, admin (users, roles, audit log), account settings.
- All actions available in the UI shall also be available via the API (the UI is a client of the same API).
- Error states shall be explicit: every failure shows what happened, what was affected, and the next step — never a bare "something went wrong".

### 6.2 API Interface

- REST API served by FastAPI at `/api/v1`, documented with OpenAPI (auto-generated, available at `/api/docs` in non-production environments).
- Authentication: JWT bearer token (or the HttpOnly cookie session in the browser flow).
- Standard error envelope: `{ "detail": "...", "code": "..." }`; HTTP status codes used consistently (400 validation, 401 unauthenticated, 403 unauthorised, 404 not found, 409 conflict, 422 invalid input, 429 rate-limited, 500 server error).
- Key endpoints (full contract in [ARCHITECTURE.md](ARCHITECTURE.md)):

| Resource | Endpoints |
|---|---|
| Auth | `POST /auth/register`, `POST /auth/login`, `POST /auth/refresh`, `POST /auth/logout`, `GET /auth/github`, `GET /auth/github/callback`, `POST /auth/password-reset` |
| Repositories | `POST /repos`, `GET /repos`, `GET /repos/{id}`, `DELETE /repos/{id}` |
| Scans | `POST /repos/{id}/scans`, `GET /scans/{id}`, `GET /scans/{id}/status`, `DELETE /scans/{id}` |
| Findings | `GET /scans/{id}/findings`, `GET /findings/{id}`, `PATCH /findings/{id}` (triage/override) |
| Reports | `POST /scans/{id}/reports`, `GET /reports/{id}`, `GET /reports/{id}/download` |
| Admin | `GET /admin/users`, `PATCH /admin/users/{id}/role`, `GET /admin/audit-log` |

### 6.3 External Service Interfaces

| Service | Use | Protocol / notes |
|---|---|---|
| GitHub REST API | Repository existence/public-status check; authorised cloning of private repos; OAuth sign-in and authorisation. | HTTPS; token scoped to the minimum necessary (`repo` only for private-repo access, `read:user` for sign-in). |
| OSV API | Vulnerability lookup by package name + version (`POST /v1/querybatch` preferred). | HTTPS; responses cached in Redis for 24 h per package@version. |
| Email provider | Verification, password-reset, and optional scan-completion emails. | SMTP or provider API; configured via environment; no email content shall contain secrets. |
| Semgrep | SAST engine, invoked as a subprocess in the worker sandbox. | Pinned version; output SARIF/JSON. |
| Gitleaks | Secret detection, invoked as a subprocess in the worker sandbox. | Pinned version; output JSON; secrets redacted at capture. |

### 6.4 Data Interfaces

- Findings are stored in PostgreSQL per the schema in [DATABASE.md](DATABASE.md).
- JSON reports follow a versioned schema (`report_schema_version: 1`); breaking changes increment the version.
- No personal data shall be exported to any third party; OSV queries contain only package names and versions, never source code, file paths, or usernames.

---

## 7. Use Cases

Actors: **Developer**, **Analyst**, **Viewer**, **Admin**, **System** (the platform itself), **GitHub**, **OSV API**.

### UC-01 — Register and verify an account

| Field | Content |
|---|---|
| Actor | Developer (unauthenticated) |
| Preconditions | None. |
| Main flow | 1. User opens sign-up, enters email and password. 2. System validates the password policy (FR-02) and creates an inactive account. 3. System sends a verification email. 4. User clicks the link; the system activates the account and signs the user in. |
| Alternate flows | 4a. Link expired/invalid → system shows an error and offers to resend. 2a. Email already registered → generic message "If this email is registered, a verification link has been sent" (no account-enumeration). |
| Postconditions | Active account exists; verification event in audit log. |
| Covers | FR-01, FR-02 |

### UC-02 — Sign in with GitHub OAuth

| Field | Content |
|---|---|
| Actor | Developer |
| Preconditions | User has a GitHub account. |
| Main flow | 1. User clicks "Sign in with GitHub". 2. System redirects to GitHub with PKCE challenge. 3. User authorises; GitHub redirects back with a code. 4. System exchanges the code, fetches the GitHub user ID, matches or creates the account (FR-04), and issues a session. |
| Alternate flows | 3a. User denies authorisation → system returns to sign-in with "GitHub sign-in was cancelled". 4a. GitHub user ID already linked to a different email account → system links by GitHub ID and does not merge accounts silently; the user is told to sign in with the original method. |
| Postconditions | Authenticated session; OAuth event in audit log. |
| Covers | FR-04, FR-05 |

### UC-03 — Submit a public GitHub repository for scanning

| Field | Content |
|---|---|
| Actor | Developer / Analyst |
| Preconditions | Signed in; role is Developer, Analyst, or Admin. |
| Main flow | 1. User pastes a GitHub URL. 2. System validates the URL and confirms the repo is public (FR-08). 3. System verifies `package.json` exists (FR-11). 4. System creates a scan in `queued` state and returns its ID. 5. Worker clones, scans, correlates, and scores (FR-15–FR-26). 6. User is notified on completion (FR-48) and views results on the dashboard. |
| Alternate flows | 2a. Repo is private or does not exist → error naming the problem and pointing to private-repo authorisation (UC-04). 3a. No `package.json` → rejection message per FR-11. 5a. An engine fails → scan completes as `partial` with the missing results labelled (FR-19). |
| Postconditions | Scan record with findings and risk scores; audit entry for the submission. |
| Covers | FR-08, FR-11, FR-12, FR-13, FR-14, FR-15–FR-26, FR-47 |

### UC-04 — Authorise and scan a private repository

| Field | Content |
|---|---|
| Actor | Developer / Analyst |
| Preconditions | Signed in; user has access to the private repository on GitHub. |
| Main flow | 1. User chooses "Private repository" and connects GitHub with the `repo` scope. 2. System lists the user's accessible repositories. 3. User selects one repository. 4. System clones it with the encrypted OAuth token (FR-09, C-06) and proceeds as UC-03 from step 4. |
| Alternate flows | 2a. User revokes GitHub access mid-scan → scan fails with "authorisation revoked" and the stored token is deleted. |
| Postconditions | Scan record; OAuth token stored encrypted and scoped to that repository's access only. |
| Covers | FR-09, FR-12, C-06 |

### UC-05 — Upload a ZIP archive for scanning

| Field | Content |
|---|---|
| Actor | Developer / Analyst |
| Preconditions | Signed in; archive is a ZIP of a Node.js/React project. |
| Main flow | 1. User uploads a ZIP. 2. System validates size and archive safety (FR-10, C-04). 3. System extracts to an isolated directory and verifies `package.json`. 4. Scan proceeds as UC-03 from step 5 (no Git history — Gitleaks scans the extracted tree only). |
| Alternate flows | 2a. Archive fails validation → rejected before extraction, with the specific reason. 3a. No `package.json` → rejection per FR-11. |
| Postconditions | Scan record; extracted files deleted after the scan (C-07). |
| Covers | FR-10, FR-11, FR-17, C-04, C-07 |

### UC-06 — Triage a finding

| Field | Content |
|---|---|
| Actor | Analyst / Admin |
| Preconditions | Signed in; scan is complete; finding exists. |
| Main flow | 1. Analyst opens the finding detail view (FR-33). 2. Analyst reviews the evidence, reachability chain, and risk breakdown. 3. Analyst sets the status to confirmed / false positive / fixed with an optional comment (FR-34). 4. System records the change in the audit log and updates the dashboard counts. |
| Alternate flows | 3a. Analyst overrides the risk score (FR-28) → original score stays visible; override, reason, and author are recorded. |
| Postconditions | Finding status updated; audit entry written. |
| Covers | FR-28, FR-33, FR-34, FR-44 |

### UC-07 — Export a report

| Field | Content |
|---|---|
| Actor | Developer / Analyst / Viewer |
| Preconditions | Signed in; scan is complete. |
| Main flow | 1. User opens the scan and chooses PDF or JSON. 2. System generates the report (FR-37/FR-38; queued if > 100 findings per FR-39). 3. User downloads the report; the download is written to the audit log. |
| Alternate flows | 2a. Report generation fails → user sees a retry option (NFR-10). |
| Postconditions | Report file available for download within the retention period. |
| Covers | FR-37, FR-38, FR-39, FR-40, FR-44 |

### UC-08 — Manage users and review the audit log

| Field | Content |
|---|---|
| Actor | Admin |
| Preconditions | Signed in as Admin. |
| Main flow | 1. Admin opens the admin panel. 2. Admin changes a user's role or deactivates an account (FR-43). 3. Admin filters the audit log by actor, action, or date range (FR-45). |
| Alternate flows | 2a. Admin attempts to edit or delete an audit entry → no such API exists; the action is refused (FR-45). |
| Postconditions | Role change effective immediately; audit entries exist for the admin's own actions. |
| Covers | FR-41, FR-42, FR-43, FR-44, FR-45 |

### UC-09 — View the dashboard and findings explorer

| Field | Content |
|---|---|
| Actor | Viewer (any signed-in role) |
| Preconditions | Signed in; at least one scan exists. |
| Main flow | 1. User opens the dashboard (FR-31). 2. User filters the findings explorer by severity, engine, reachability, or status (FR-32). 3. User opens a finding to see its full detail and risk breakdown (FR-33). |
| Alternate flows | 1a. No scans yet → dashboard shows an empty state with a "Scan your first repository" action. 1b. A scan ran while OSV was unavailable → dashboard shows the degraded-service indicator (FR-31). |
| Postconditions | None (read-only). |
| Covers | FR-31, FR-32, FR-33 |

---

## 8. User Stories

| ID | As a… | I want to… | So that… | Acceptance (summary) | Priority |
|---|---|---|---|---|---|
| US-01 | Developer | Sign up with my email and sign in with GitHub | I can start scanning without creating yet another password | FR-01, FR-04; one account per GitHub ID | Must |
| US-02 | Developer | Paste a public GitHub repo URL and get a scan | I learn whether my project has known vulnerabilities | UC-03; scan completes within 10 min for the reference size (NFR-05) | Must |
| US-03 | Developer | Upload a ZIP of my project | I can scan code that is not on GitHub yet | UC-05; malicious archives rejected (C-04) | Must |
| US-04 | Developer | See my riskiest findings first, with a plain explanation of each score | I fix what matters most instead of drowning in a long list | FR-27, FR-29; every score recomputable by hand | Must |
| US-05 | Developer | See whether a vulnerable dependency is actually used by my code | I don't waste time on vulnerabilities that can't hurt me | FR-23, FR-25; reachability label + import chain on each finding | Must |
| US-06 | Developer | Download a PDF report of a scan | I can share results with my team or my guide | FR-37; report matches the explorer's findings | Must |
| US-07 | Analyst | Mark findings as confirmed or false positive, with a comment | The team shares one triage state and the reasoning is preserved | FR-34; status change in audit log | Must |
| US-08 | Analyst | Override a risk score when the formula misses context | Human judgement can correct the automation, transparently | FR-28; original score remains visible | Should |
| US-09 | Viewer (Team Lead) | See a dashboard of findings by severity across repos | I can judge the project's security posture at a glance | FR-31; read-only, no scan controls visible | Must |
| US-10 | Admin | Assign roles and review who did what | Access stays least-privilege and actions are accountable | FR-41–FR-45; audit log immutable | Must |
| US-11 | Developer | Know when a scan is partial because a service was down | I don't mistake missing results for a clean bill of health | FR-19, FR-31; degraded indicator names the service | Must |
| US-12 | Developer | Have my private repo scanned only after I explicitly authorise it | My private code is never accessed without my consent | FR-09, C-06; no cloning without OAuth grant | Must |

---

## 9. Traceability and Appendices

### 9.1 Requirement-to-Use-Case Traceability (summary)

| Use case | Functional requirements |
|---|---|
| UC-01 | FR-01, FR-02 |
| UC-02 | FR-04, FR-05 |
| UC-03 | FR-08, FR-11, FR-12, FR-13, FR-14, FR-15–FR-26, FR-47 |
| UC-04 | FR-09, FR-12, C-06 |
| UC-05 | FR-10, FR-11, FR-17, C-04, C-07 |
| UC-06 | FR-28, FR-33, FR-34, FR-44 |
| UC-07 | FR-37, FR-38, FR-39, FR-40, FR-44 |
| UC-08 | FR-41, FR-42, FR-43, FR-44, FR-45 |
| UC-09 | FR-31, FR-32, FR-33 |

### 9.2 Risk Formula — Change Control

The formula in §3.5 is versioned. The initial version is **formula v1.0** (weights 0.35 / 0.20 / 0.15 / 0.15 / 0.15). Any change to weights, input definitions, or bands requires:

1. A new formula version number.
2. Re-scoring of existing findings only on explicit user action (FR-30).
3. Both the old and new scores visible on any re-scored finding.

### 9.3 Evaluation Alignment

Acceptance of this SRS is tied to the evaluation criteria in [EVALUATION_PLAN.md](../research/EVALUATION_PLAN.md): precision/recall of findings against a labelled dataset, correctness of reachability labels, agreement between computed risk scores and expert ranking, and scan-time measurements against NFR-05/NFR-06. No evaluation result is claimed in this document.

### 9.4 Glossary of Scan States

| State | Meaning |
|---|---|
| `queued` | Scan accepted, waiting for a worker. |
| `cloning` | Repository or archive being fetched and validated. |
| `scanning` | One or more engines running. |
| `correlating` | Evidence correlation and deduplication in progress. |
| `scoring` | Reachability analysis and risk scoring in progress. |
| `complete` | All engines finished successfully; results final. |
| `partial` | Finished, but at least one engine failed or a service was unavailable; missing results are labelled. |
| `failed` | Scan could not complete (e.g. clone failure, authorisation revoked). |
| `timed-out` | Scan exceeded the per-scan timeout; partial results retained. |

### 9.5 Document History Note

This is version 0.1, a Phase 0 draft. It will be revised after the Project Guide's review; each revision will add a row to the Revision History table in the Document Control section. Nothing in this document asserts that any code, scan, test, or integration has been built or run.

---

*End of SRS v0.1 — RiskScope — 2026-11-26*

---

## Implementation status notes — Phase 5 (2026-11-26, dated; the requirements above are unchanged)

- **D-03 (concurrent scans, proposed 2): ADOPTED-PENDING-CONFIRMATION
  (2026-11-26).** Implemented as `MAX_CONCURRENT_SCANS_PER_USER=2`; owner to
  confirm by 2026-12-10.
- **D-05 (report retention, proposed 90 days): ADOPTED-PENDING-CONFIRMATION
  (2026-11-26).** Implemented as `REPORT_RETENTION_DAYS=90` with the nightly
  `purge_old_reports` beat task; owner to confirm by 2026-12-17.
- **SCAN_TIMEOUT discrepancy (FR-20 vs ARCHITECTURE §6.3):** FR-20 proposes
  30 min (1800 s); ARCHITECTURE §6.3 says 600. Adopted 1800 s as the
  per-scan timeout (`SCAN_TIMEOUT_SECONDS=1800`); per-scanner timeouts are
  600 s each inside that budget.
- **FR-28 (score override) NOT implemented.** Triage (FR-34) exists; an
  Analyst/Admin override of the computed risk score, with the original score
  kept visible, does not. Recorded as a gap, not claimed.
- **FR-39 (async report generation for >100 findings) NOT implemented.**
  Report generation is synchronous in the request. Recorded as a gap.
- **H5 vs NFR-05 scan-time target:** the evaluation plan's H5 target (5 min)
  is stricter than NFR-05 (10 min). Still to be confirmed before Phase 6.
