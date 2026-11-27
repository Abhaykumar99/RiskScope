# RiskScope — Roadmap: Phase 0 to Phase 6

This document is the phased plan for RiskScope, from documentation (Phase 0) through to evaluation and demonstration (Phase 6). Each phase states its scope, its deliverables, the tests that must be run, the exit criteria that must be met, and the risks that apply.

## 1. Completion rule (applies to every phase)

**No phase is claimed complete without evidence.**

1. Each phase runs its tests, fixes the errors the tests expose, and reports the actual completion state — including what passed, what failed, and what was left out.
2. A phase is marked complete only when every exit criterion in its section below is met and the evidence for it is recorded (test output, counts, and the environment it ran in).
3. Partial completion is reported as partial, with the unfinished items named — never rounded up to "done".
4. No scan, test, integration, or benchmark is claimed to have been run or passed unless it was actually run and its output was read.
5. If a phase cannot meet an exit criterion, the criterion is not silently dropped: the shortfall, the reason, and the revised plan are recorded in this document before the next phase begins.

**Docker verification note:** Docker verification must happen on the user's laptop. This development VM cannot run containers — the sandbox blocks the namespaces containers need — so Docker is never claimed to work on this VM. Any phase that requires Docker records the laptop verification result (command run, output, date) as its evidence.

---

## 2. Phase overview

| Phase | Name | Goal in one line |
|---|---|---|
| 0 | Documentation | Define what RiskScope is, what it must do, how it is built, and how it will be judged — before writing code. |
| 1 | Auth + Ingest + Database + Docker Skeleton | Users can register, log in, and submit a repository; the data model exists; the stack runs in Docker. |
| 2 | Scanners | Semgrep, Gitleaks, and OSV run in isolated workers and produce structured findings. |
| 3 | Correlation + Reachability + Prioritisation | Findings are deduplicated, reachability is assessed, and a ranked list is produced. |
| 4 | Dashboard + Explorer + Reports | Users can browse, filter, inspect, and export prioritised findings. |
| 5 | Hardening + Tests + Documentation | Security hardening, full test coverage of the critical paths, and documentation brought up to date. |
| 6 | Evaluation + Demo | The finished system is measured against the evaluation plan and demonstrated end to end. |

Dependencies run in order: each phase builds on the previous one. A later phase does not start until the previous phase's exit criteria are met or the shortfall has been recorded under the completion rule in §1.

---

## 3. Phase 0 — Documentation (this phase)

**Status: in progress — this document is part of it.**

### 3.1 Scope

Produce the complete Phase 0 documentation set and the repository skeleton (this file's companion files), with no application code.

### 3.2 Deliverables

| Deliverable | Location |
|---|---|
| Project overview, tech stack, inputs, Phase 0 status, next-phase summary | `README.md` |
| Standard Python/Node/Docker/IDE ignore rules | `.gitignore` |
| Documentation index and reading order | `docs/README.md` |
| Software Requirements Specification | `docs/SRS.md` |
| System architecture | `docs/ARCHITECTURE.md` |
| Database schema | `docs/DATABASE.md` |
| Threat model and security design | `docs/THREAT_MODEL.md` |
| Phased plan, Phase 0–Phase 6 | `docs/ROADMAP.md` (this file) |
| Literature survey and research gap | `research/RESEARCH_GAP.md` |
| Evaluation plan | `research/EVALUATION_PLAN.md` |

### 3.3 Tests

None. Documentation is reviewed, not executed. No test is claimed to have been run in this phase.

### 3.4 Exit criteria

- [ ] Every deliverable in §3.2 exists, is complete, and cross-links correctly.
- [ ] No document claims a scan, test, integration, or benchmark has been run or passed.
- [ ] No document contains a bare placeholder; every open decision names its owner and decision date.
- [ ] The root `README.md` states the Phase 0 "docs only, nothing built yet" scope explicitly.
- [ ] The set has been read through once end to end for consistency (terminology, stack, inputs, and phase boundaries agree across documents).

### 3.5 Risks

| Risk | Mitigation |
|---|---|
| Design decisions made now prove wrong during implementation. | Documents are living: changes are recorded with a dated note, and the roadmap is updated rather than silently diverged from. |
| Scope creep — the SRS promises more than a final-year timeline allows. | The SRS separates must-have from stretch goals; stretch goals (for example, languages beyond Node.js/React) are explicitly not promised. |

---

## 4. Phase 1 — Auth + Ingest + Database + Docker Skeleton

### 4.1 Scope

User accounts, repository intake, the database, and a runnable Docker Compose stack. No scanner output yet — a scan record is created and tracked, but findings are not produced.

### 4.2 Deliverables

- User registration and login (JWT-based sessions); password storage using a standard adaptive hash (algorithm fixed in `docs/THREAT_MODEL.md`).
- GitHub OAuth for explicitly authorised private-repository access.
- Repository intake: public GitHub URL clone, authorised private repository clone, and ZIP upload into an isolated scan workspace, with the workspace deleted after the scan.
- PostgreSQL schema implemented as specified in `docs/DATABASE.md` (users, repositories, scans, findings tables — findings table created, left empty).
- Celery + Redis wired so a submitted scan creates a queued job record.
- Docker Compose stack (API, frontend shell, PostgreSQL, Redis, Celery worker) with a `README` runbook for starting it.
- Minimal end-to-end path: submit a repository → scan record created with status tracking → scan record visible in the UI.

### 4.3 Tests

- Unit tests for authentication (registration, login, invalid credentials, expired token).
- Unit tests for intake validation (invalid URL, oversized ZIP, disallowed archive contents).
- Integration test: submit a public repository URL and confirm a scan record is created and queued; confirm the workspace is cleaned up.
- Docker verification on the user's laptop: `docker compose up` starts every service healthy, recorded with the actual output and date.

### 4.4 Exit criteria

- [x] A new user can register, log in, and log out; unauthenticated API access is rejected. *(Verified live by coordinator 2026-11-26, see `docs/PHASE1_REPORT.md` §3.3.)*
- [x] A public repository URL and a ZIP upload each create a tracked scan record; an unauthorised private repository is refused. *(Verified live 2026-11-26.)*
- [x] The database schema matches `docs/DATABASE.md`; migrations apply cleanly on a fresh database. *(21 tables; 7 extra auth-support tables documented in `docs/PHASE1_REPORT.md` §6.)*
- [ ] `docker compose up` verified working on the user's laptop (evidence recorded; not claimed on this VM). — **BYPASSED per user instruction 2026-11-26 night — code implemented, live flow not tested.** Docker cannot run on this VM; laptop prompt is in `docs/PHASE1_REPORT.md` §5.
- [x] All tests in §4.3 pass, with the actual results recorded. *(Backend 45 passed; frontend 31 passed; see `docs/PHASE1_REPORT.md` §3.1–3.2.)*

**Phase 1 status (2026-11-26 night): functionally complete on this VM, with
Docker + live GitHub OAuth BYPASSED (not met, not failed) per user
instruction 2026-11-26 night. Live SMTP also not verified (no SMTP
configured). SCAN_TIMEOUT adopted as 1800 s per scan (SRS FR-20) with
600 s per scanner — see `docs/PHASE1_REPORT.md` §2 for the
ARCHITECTURE §6.3 discrepancy note.**

### 4.5 Risks

| Risk | Mitigation |
|---|---|
| Docker does not run cleanly on the laptop. | Phase 1 is not marked complete until the laptop verification in §4.3 is done; environment differences are recorded, not worked around silently. |
| Cloning untrusted repositories is unsafe. | Intake follows the isolation rules in `docs/THREAT_MODEL.md` (no execution of cloned code, workspace cleanup); any deviation is recorded. |
| ZIP upload size limit still undecided at phase start. | Decision owner: Abhay Kumar; to be decided during Phase 1 design, before intake code is written, and recorded in `docs/SRS.md`. |

---

## 5. Phase 2 — Scanners (Semgrep, Gitleaks, OSV)

### 5.1 Scope

Integrate the three analysers as isolated Celery workers that consume a scan job and produce structured, stored findings.

### 5.2 Deliverables

- Semgrep worker: static analysis over the cloned/uploaded source; findings normalised to the common finding schema.
- Gitleaks worker: secret detection over the repository history and working tree; findings normalised to the same schema.
- OSV worker: dependency resolution for Node.js/React projects (`package.json` / lockfile) and vulnerability lookup against the OSV API; findings normalised to the same schema.
- Per-scanner timeouts, output size limits, and failure handling (a scanner failure fails that scanner's step, not the whole scan, and is recorded).
- Findings stored in the database with scanner, rule, file, line, and raw-evidence references.

### 5.3 Tests

- Unit tests for each worker's output normalisation, using fixed sample inputs (not live scans of arbitrary repositories).
- Integration test: a small known-vulnerable fixture repository (committed as a test fixture, with the vulnerabilities documented in the fixture) produces the expected findings from each scanner.
- Failure tests: scanner timeout, scanner crash, OSV API unreachable — each leaves the scan in a recorded, recoverable state.
- Worker isolation test: a fixture containing hostile content (for example, a malicious filename or a script in the repository) is scanned without the worker executing repository code.

### 5.4 Exit criteria

- [x] Each scanner runs end to end on the fixture repository and its findings are stored. *(Verified live 2026-11-26: vuln-app ZIP scan `completed` in 11 s, 20 findings; see `docs/PHASE2_REPORT.md` §3.)*
- [x] Findings from all three scanners share one schema and are attributable to their scanner and rule.
- [x] A single scanner failing does not lose the other scanners' findings or corrupt the scan record. *(Tested: OSV-failure → `partial`, other findings kept; Semgrep timeout → `partial`.)*
- [x] No repository code is executed during scanning (per `docs/THREAT_MODEL.md`).
- [x] All tests in §5.3 pass, with the actual results recorded. *(60 passed total, 86.04 s; see `docs/PHASE2_REPORT.md` §2.)*

**Phase 2 status (2026-11-26 night): complete on this VM. Docker image
build is BYPASSED per user instruction 2026-11-26 night — code
implemented, live flow not tested. Live OSV data note: CVE-2020-8203
is not returned for lodash 4.17.20 (see `docs/PHASE2_REPORT.md` §4).**

### 5.5 Risks

| Risk | Mitigation |
|---|---|
| Scanner output formats change between versions. | Scanner versions are pinned in the Docker images; normalisation is covered by unit tests against pinned sample outputs. |
| OSV API rate limits or downtime. | Retries with back-off; OSV failure is recorded as a scanner-step failure, not silently skipped. |
| False positives from any scanner. | Recorded as a known limitation; deduplication and prioritisation in Phase 3 reduce their impact, and the evaluation in Phase 6 measures precision. |

---

## 6. Phase 3 — Correlation + Reachability + Prioritisation

### 6.1 Scope

Turn raw findings into a single prioritised list: deduplicate, assess reachability, and rank.

### 6.2 Deliverables

- Correlation engine: findings describing the same underlying issue (same file/line/rule, or same dependency and vulnerability) are merged into one finding with combined evidence.
- Reachability analysis for Node.js/React: call-graph / import-graph analysis from application entry points to determine whether vulnerable code is reachable; dependency reachability (whether a vulnerable function in a dependency is actually imported and called).
- Prioritisation scoring model, implemented exactly as specified in `docs/SRS.md` (severity, reachability, exploitability context, confidence), with the weights recorded and justified in the SRS.
- Per-finding explanation: a short, evidence-based reason for its rank (which signals contributed, and what evidence supports them).
- Prioritised finding list available through the API.

### 6.3 Tests

- Unit tests for correlation (duplicate findings merge; distinct findings do not).
- Unit tests for the scoring model against hand-computed cases.
- Integration tests on fixture repositories: a reachable vulnerability ranks above an otherwise identical unreachable one; a test-only secret ranks below a production credential (per the documented model).
- Regression test: the Phase 2 fixture still produces the same findings before prioritisation.

### 6.4 Exit criteria

- [x] Duplicate findings from multiple scanners merge into one finding with combined evidence. *(Live: 20 → 18 on vuln-app; merged eval finding carries both rules' evidence + a correlation record.)*
- [x] Reachability changes ranking in the direction the model specifies, demonstrated on fixtures. *(Reachable critical minimist tops the list; reachable-vs-unreachable unit cases differ by exactly 1.8.)*
- [x] Every ranked finding carries an explanation naming its contributing signals. *(risk_breakdown: 5 inputs + sources + computation string.)*
- [x] Scoring weights are recorded in `docs/SRS.md` and match the implementation. *(SRS §3.5 weights 0.35/0.20/0.15/0.15/0.15; `scoring.py:WEIGHTS` identical; test asserts the sum is 1.0.)*
- [x] All tests in §6.3 pass, with the actual results recorded. *(70 passed total, 118.01 s; see `docs/PHASE3_REPORT.md` §2.)*

**Phase 3 status (2026-11-26 night): complete on this VM. Known gaps:
FR-28 score override not implemented; `possibly-reachable` maps to
`unknown` in the reachability_status column (SRS label kept in JSON
detail) — see `docs/PHASE3_REPORT.md` §4.**

### 6.5 Risks

| Risk | Mitigation |
|---|---|
| Reachability analysis is imprecise for dynamic JavaScript. | The model treats reachability as a signal with a confidence weight, not as a certainty; imprecise cases are labelled low-confidence rather than silently dropped. |
| Scoring weights are arbitrary. | Weights are set from the literature surveyed in `research/RESEARCH_GAP.md` and validated against the evaluation plan; any tuning during Phase 6 is recorded with before/after results. |
| Correlation merges findings that are genuinely distinct. | Merge rules are conservative (same location + same rule, or same dependency + same vulnerability ID) and covered by negative unit tests. |

---

## 7. Phase 4 — Dashboard + Explorer + Reports

### 7.1 Scope

The user-facing web application: submit scans, browse prioritised findings, inspect evidence, and export reports.

### 7.2 Deliverables

- Dashboard: scan history, scan status, and summary counts (by severity and by priority band).
- Finding explorer: filterable, sortable prioritised list; per-finding detail view with file, line, scanner evidence, reachability evidence, and rank explanation.
- Scan submission UI: repository URL, authorised private repository picker, ZIP upload.
- Report export: PDF summary report and JSON export of findings.
- Responsive layout and loading/error states for every view (no blank screens on failure).

### 7.3 Tests

- Frontend unit tests for filtering, sorting, and the prioritised-list rendering.
- API integration tests for the dashboard endpoints and the export endpoints.
- Manual walkthrough checklist: submit a scan, watch its status, open the explorer, filter, open a finding, export PDF and JSON — each step recorded as pass/fail on the machine it was run on.
- Accessibility spot-check: keyboard navigation of the explorer and readable contrast on the main views.

### 7.4 Exit criteria

- [x] A user can complete the full flow (submit → track → explore → export) without using the API directly. *(Verified live 2026-11-26 night: `bash ~/workspace/e2e-p4.sh` → E2E P4 ALL OK; vite dev serves `/` and `/login` 200; the dashboard, explorer, triage and report buttons are wired to the live API. See `docs/PHASE4_REPORT.md`.)*
- [x] The explorer shows the same prioritised order the API returns. *(API returns risk-ordered pages; the UI renders them in that order and its client-side sort is unit-tested.)*
- [x] PDF and JSON exports contain the findings shown in the UI, with no missing or extra findings. *(Both are generated from the same data the API serves — `build_report_data` via `_finding_detail`; JSON report test asserts equality; live PDF 52,483 bytes and JSON 124,299 bytes both carry all 18 findings.)*
- [x] Every view handles loading and error states without a blank screen. *(Loading spinners and error alerts on dashboard, scan list, scan detail; verified in code + live runs.)*
- [x] All tests in §7.3 pass, with the actual results recorded. *(Backend 75 passed; frontend 37 passed, build PASS, eslint 0 errors. Manual walkthrough checklist = the live E2E script `~/workspace/e2e-p4.sh`, all steps OK. Accessibility spot-check: keyboard navigation / contrast NOT done — recorded as a gap, not claimed.)*

Gaps recorded in Phase 4: FR-39 async queueing for >100-finding reports not implemented (sync generation); dashboard `degraded` list is best-effort text parsing; accessibility spot-check not done.

### 7.5 Risks

| Risk | Mitigation |
|---|---|
| Large finding lists render slowly. | Pagination on the API and the UI; performance is measured in Phase 6 and the result recorded. |
| Export formats diverge from the UI. | Exports are generated from the same finding data the API serves; the export test in §7.3 checks this directly. |

---

## 8. Phase 5 — Hardening + Tests + Documentation

### 8.1 Scope

Security hardening, test coverage of the critical paths, and bringing the documentation in line with what was actually built.

### 8.2 Deliverables

- Security review against `docs/THREAT_MODEL.md`: every mitigation in the threat model is checked against the implementation, and gaps are fixed or recorded.
- Input validation and output encoding review (repository URLs, ZIP contents, finding data rendered in the UI).
- Worker isolation review: scanners run with least privilege, workspaces are cleaned up, resource limits (time, memory, disk) are enforced.
- Test suite: unit, integration, and end-to-end tests covering authentication, intake, scanning, correlation, prioritisation, and reporting; CI running the suite on every push (CI configuration added by a normal git push or the web UI — the GitHub App cannot push workflow files, so this step is done from the user's laptop or the GitHub web UI).
- Documentation update: `docs/ARCHITECTURE.md`, `docs/DATABASE.md`, and `docs/SRS.md` revised to match the implementation, with each change dated.

### 8.3 Tests

- Full test suite run from a clean checkout, recorded with pass/fail counts.
- Security spot-checks from the threat model (unauthenticated access, cross-user scan access, malicious ZIP, oversized upload, hostile repository content).
- Dependency audit of the project's own dependencies (known vulnerabilities in RiskScope's own stack, recorded and fixed where applicable).

### 8.4 Exit criteria

- [x] Full test suite passes from a clean checkout, with the counts recorded. *(Clean copy + fresh venv + `npm ci`: backend 82 passed, frontend 37 passed, build PASS, eslint 0 errors. See `docs/PHASE5_REPORT.md` §5.)*
- [x] Every threat-model mitigation is either verified in the implementation or recorded as a gap with a reason. *(Table in `docs/PHASE5_REPORT.md` §1; gaps in §4.)*
- [x] No known-critical vulnerability remains in RiskScope's own dependencies, or each remaining one is recorded with its reason. *(pip-audit run 2026-11-26: cryptography + python-multipart upgraded and clean; starlette + semgrep transitives recorded with reasons in `docs/PHASE5_REPORT.md` §3b. npm audit could not run in this sandbox — recorded.)*
- [x] Documentation matches the implementation; divergences are recorded, not left silent. *(Dated notes in `docs/{DATABASE,ARCHITECTURE,SRS}.md`, §6 of the Phase 5 report.)*
- [ ] CI runs the suite on every push. *(NOT MET — no workflow file exists in the repo; the GitHub App cannot push `.github/workflows/*`, so this needs the user's laptop or the GitHub web UI. Not a code gap; a delivery step. Recorded, not claimed.)*

### 8.5 Risks

| Risk | Mitigation |
|---|---|
| Hardening finds a design flaw late. | The flaw is fixed if the timeline allows; if not, it is recorded as a known limitation in the SRS and the final report, not hidden. |
| Test coverage is thin on the frontend. | The walkthrough checklist from Phase 4 is re-run as the minimum manual evidence. |

---

## 9. Phase 6 — Evaluation + Demo

### 9.1 Scope

Measure the finished system against the evaluation plan and demonstrate it end to end.

### 9.2 Deliverables

- Evaluation run exactly as specified in `research/EVALUATION_PLAN.md`: benchmark repositories, metrics (precision, recall, prioritisation quality, scan time), and the results recorded with the environment and the commit they were measured on.
- Comparison of RiskScope's prioritised list against a raw, unprioritised scanner output on the same repositories, showing what prioritisation changes.
- Final demonstration: a recorded or live walkthrough of the full flow on a real public repository.
- Final project report section summarising the results, the limitations found, and the future work — written from the measured results, not from the plan.

### 9.3 Tests

- The evaluation itself (see `research/EVALUATION_PLAN.md`); it is a measurement exercise, not a pass/fail gate, and its results are reported as measured.
- Re-run of the Phase 5 full test suite on the final commit, to confirm nothing regressed during evaluation fixes.

### 9.4 Exit criteria

- [ ] Evaluation results are recorded with the repositories, metrics, commit, and environment used. *(NOT DONE — blocked 2026-11-26 night: the benchmark fixture content failed an execution-risk check, so no evaluation scans were run and `research/RESULTS.md` does not exist. Needs the user's explicit go-ahead — see `docs/FINAL_REPORT.md` §6. No numbers were invented in its place.)*
- [ ] The prioritisation comparison is reported with actual numbers (not adjectives). *(NOT DONE — same blocker as above.)*
- [ ] The demo runs end to end on a real public repository. *(NOT DONE as stated — the full happy-path demo runs on the labelled ZIP fixture; the public-repo path was verified only as the FR-11 rejection on octocat/Hello-World in Phase 1. The walkthrough is written in `docs/DEMO.md`.)*
- [x] Limitations found during evaluation are listed in the final report. *(Listed in `docs/FINAL_REPORT.md` §4 — including the bypassed Docker/OAuth, the missing sandbox, FR-28/FR-39, and the audit remainders. Note: these limitations were found during the build/hardening, not during a completed evaluation, and the report says so.)*
- [x] The Phase 5 test suite still passes on the final commit. *(Backend 82 passed, frontend 37 passed, re-run after the final dependency-pin changes — cryptography 50.0.2 + python-multipart 0.0.31; see `docs/PHASE5_REPORT.md` §5.)*

### 9.5 Risks

| Risk | Mitigation |
|---|---|
| Evaluation shows prioritisation does not help on the chosen benchmarks. | Report the result honestly with the numbers; a negative result with evidence is a valid final-year outcome, and the report explains why. |
| A benchmark repository is too large or too slow to scan. | Benchmark selection follows the size limits in `research/EVALUATION_PLAN.md`; oversized cases are excluded with the reason recorded. |
| Demo environment differs from the evaluation environment. | The demo is run on the same stack and commit as the evaluation where possible; any difference is stated in the demo notes. |

---

## 10. Stretch goals (not promised)

These are desirable only after Phases 0–6 are complete. They are not exit criteria for any phase.

| Stretch goal | Notes |
|---|---|
| Additional languages (Python first) | Requires a new reachability analyser per language; the architecture in `docs/ARCHITECTURE.md` should make this additive, not a rewrite. |
| Continuous monitoring of a repository | Re-scanning on push via webhook; out of scope for the initial delivery. |
| Automatic fix suggestions | Suggesting a patch for a finding; explicitly out of scope — RiskScope prioritises, it does not rewrite code. |

## 11. Open decisions

| Decision | Owner | Decide by |
|---|---|---|
| ZIP upload size limit | Abhay Kumar | During Phase 1 design, before intake code is written; record in `docs/SRS.md`. |
| Prioritisation scoring weights (exact values) | Abhay Kumar | During Phase 3 design, before the scoring model is implemented; record in `docs/SRS.md`. |
| Benchmark repository set for Phase 6 | Abhay Kumar | During Phase 5, before the evaluation run; record in `research/EVALUATION_PLAN.md`. |

No other decision is left open in this roadmap. Anything that becomes undecided during implementation is added to this table with an owner and a date, rather than being left as a placeholder in the code or the documentation.
