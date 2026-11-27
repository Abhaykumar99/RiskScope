# RiskScope — Phase 5 Report: Hardening, Clean-Checkout Tests, Documentation

Date: 2026-11-26 (night marathon). Status: **VERIFIED complete** (with the
residual risks listed in §4 — none of them is hidden).

## 1. What was checked

Every control family in `docs/THREAT_MODEL.md` §5 was checked against the
code (not against the design doc). Method: read the implementing module,
then wrote or ran a test that exercises the control. Result per family:

| Control | Verdict | Evidence |
|---|---|---|
| C-SSRF-1–5 | **Implemented** | `services/ssrf.py`: https-only, allow-list github.com/www/api/codeload (+ OSV fixed host), post-DNS IP check rejecting private/loopback/link-local/CGNAT/reserved (blocks 169.254.169.254), manual redirect re-validation (max 5), 15 s timeout, 10 MB cap. OSV client uses the same proxy-safe pattern (`trust_env=False`). Tested in Phase 1 (`test_intake.py`). |
| C-ZIP-1–5 | **Implemented** | `services/archive.py`: pre-extraction validation (absolute paths, `..`, symlinks rejected; canonical destination re-checked per file during streaming extraction), fresh per-scan workspace, `chmod 0600` on extracted files, rejected entries named in the error (name only). Tested in Phase 1. |
| C-BOMB-1–4 | **Implemented** | Limits as config (`app/config.py`): upload 200 MB, extracted 500 MB, 10,000 entries, ratio 100:1, per-scan timeout 1800 s, 2 concurrent scans/user. Streaming byte counter aborts mid-extraction. Nested archives are never extracted (nesting depth effectively 0). Tested in Phase 1. |
| C-SEC-1–5 | **Implemented** (with gaps, see §4) | Gitleaks runs with `--redact` (secret values never enter our process; stored preview is `REDA***` — stricter than the SRS's first-4-chars wording, deliberate). No call site logs a secret value (grep of all `logger.*` calls, §2). PDF applies the same redaction. Findings are per-user authorised (C-IDOR). Retention/deletion: workspaces deleted after scan + 24 h cleanup task; reports purged after 90 days (implemented this phase, below). |
| C-ESC-1–5 | **Partially implemented** — see §4 | Never execute scanned code; no install/build hooks; clone with `core.hooksPath=/dev/null` + `GIT_CONFIG_NOSYSTEM=1`; static-only reachability; pinned scanner versions recorded per scan. What is NOT there: a per-scan container/sandbox. Scanners run in-process on the host. |
| C-MAL-1–4 | **Implemented** | Manifests/lockfiles parsed as data only (never `npm install`); clone never runs hooks; reachability is a static import/require graph, never an import of app code. No future execution feature exists. |
| C-API-1–5 | **Partially implemented** — see §4 | OSV queries batched (`querybatch` + one detail fetch per vuln), de-duplicated within a scan; GitHub tokens Fernet-encrypted at rest, never logged, never sent to the browser; upstream failures mark the scan `partial`, never silent zero; scan concurrency limited. What is NOT there: a cross-scan OSV result cache with TTL. |
| C-IDOR-1–4 | **Implemented + tested this phase** | Every object endpoint checks organisation membership per request (`routers/findings.py`, `reports.py`, `scans.py`, `repositories.py`, `organizations.py`, `dashboard.py`); IDs are UUIDs. 6 new negative tests (below). |
| C-JWT-1–5 | **Implemented** | `app/security.py` + `routers/auth.py`: HS256 explicit (never `alg=none`), issuer/expiry/type required, access 15 min, rotating refresh 7 d (reuse invalidates the family), refresh tokens stored as SHA-256 hashes, logout revokes refresh + access jti, password change revokes ALL sessions, sessions listable/revocable. Tested in Phase 1 (`test_auth.py`, 16 tests). |
| C-PDF-1–5 | **Fixed this phase** | See §2. Reportlab, no network access during rendering, no JavaScript embedded, redaction applied, downloads audit-logged. Generation is synchronous (FR-39 gap, unchanged). |
| C-SUP-1–6 | **Fixed this phase** | See §3. All deps pinned; lockfiles committed (frontend `package-lock.json`); scanner versions recorded per scan. |

## 2. Fixes made in Phase 5

### 2a. PDF markup injection (C-PDF-1) — real bug, fixed + tested
`services/reports.py` interpolated untrusted strings (repo name, finding
titles, file paths, descriptions, reachability chains, fix guidance)
directly into reportlab `Paragraph(...)`, which parses a subset of XML/HTML
markup. Verified against reportlab before fixing:
- an unclosed `<b>` in a title raises `ValueError` at build time → the
  report endpoint would 500 (DoS via crafted repo content);
- `<font color=red size=99>` is honoured → a finding could restyle the
  report (misrepresentation).
Fix: every untrusted interpolation now goes through
`xml.sax.saxutils.escape`; the only markup left is our own literal
`<b>`/`<br/>`. Table cells are plain strings (never markup-parsed) and need
no escaping. New test `test_pdf_escapes_markup_in_finding_titles`
(`tests/test_authorization.py`): generation succeeds with an unclosed `<b>`
and a `<font size=99>` payload, and the tags appear literally in the
rendered PDF text (decoded from the PDF's UTF-16BE hex + literal strings).

### 2b. Orphan-report authorisation edge (C-IDOR-1) — fixed
`GET /reports/{id}` and `GET /reports/{id}/download` skipped the ownership
check when the report's scan row was missing (`if scan is not None`). An
orphaned report would have been served without authorisation. Fixed: a
missing scan now returns 404 instead of serving the report.

### 2c. Report retention (FR-40 / C-SEC-5) — implemented + tested
`REPORT_RETENTION_DAYS` (default 90, `app/config.py`) + `purge_old_reports`
Celery task (`app/tasks.py`, `maintenance` queue, nightly beat schedule in
`app/celery_app.py`): deletes report files and rows older than the
retention period. New test `test_purge_old_reports_deletes_only_expired`
(`tests/test_reports.py`): a 91-day-old report (file + row) is removed, a
fresh report survives, the old report then 404s. This also closes D-05
(see SRS.md — adopted pending confirmation by 2026-12-17). The stale
`reports.py` docstring ("deletion is a Phase 5 item") was updated.

## 3. Supply-chain fix (C-SUP-1/2) — the clean checkout caught it
A fresh `pip install -r backend/requirements.txt` **failed to resolve**
before this fix — the first clean-install attempt in the project:
- semgrep 1.187.0 requires `pyjwt[crypto]<3,>=2.15.0`, but the file pinned
  `PyJWT==2.10.1`;
- semgrep's `mcp 1.29.0` requires `pydantic>=2.11.0`, but the file pinned
  `pydantic==2.10.4`.
The main venv had silently drifted (pip upgraded both when semgrep was
installed in Phase 2: PyJWT 2.15.1, pydantic 2.14.4), so the suite passed
while the pin file — and therefore the Docker build, which runs the same
`pip install -r requirements.txt` — was broken. Fixed by raising both pins
to the versions the working venv already had and the tests already ran
against (PyJWT 2.15.1, pydantic 2.14.4). A clean install now resolves and
`pip check` is clean in both venvs (the fresh install resolves
`sse-starlette` to 3.0.3, compatible with pinned starlette 0.41.3; the main
venv's leftover 3.7.1 was aligned down to 3.0.3). The requirements.txt
comment was rewritten to record the constraint. Lesson recorded in the
report: **pins must be verified by a clean install, not by the venv that
grew them** — this is now part of the Phase 5 evidence.

## 3b. Dependency audit (ROADMAP §8.3) — `pip-audit`, 2026-11-26

Command: `pip-audit -r backend/requirements.txt` (JSON output, deduped by
package). Fixed in this phase (pins updated, full suite re-run green — §5):
- `cryptography` 44.0.0 → **50.0.2** (was: CVE-2024-12797 bundled-OpenSSL,
  CVE-2026-26007, CVE-2026-34073, PKCS#7 oracle CVE-2026-69247/69248/69249);
- `python-multipart` 0.0.20 → **0.0.31** (multipart parsing CVEs
  CVE-2026-24486, CVE-2026-40347, CVE-2026-42561, CVE-2026-53538/53539/53540).
Remaining, recorded with reasons (not fixed — see §4):
- `starlette` 0.41.3 — 7 advisories (incl. CVE-2025-54121, CVE-2025-62727,
  CVE-2026-48710, CVE-2026-48817/48818, CVE-2026-54282/54283); fixes need
  starlette ≥0.47.2, but FastAPI 0.115.6 requires starlette <0.42. Fixing
  it means upgrading FastAPI itself the night before submission — deferred
  with the reason recorded, not silently.
- `mcp` 1.29.0, `opentelemetry-api` 1.37.0, `wcmatch` 8.5.2 — transitive
  dependencies of the pinned scanner semgrep 1.187.0; fixes need a semgrep
  upgrade, which would change scan results and require re-verifying Phases
  2–3 — deferred with the reason recorded.
- `npm audit` could NOT run in this sandbox: the registry proxy returns
  403 `policy_denied` on the audit endpoint. Frontend dependency audit is
  therefore not verified; the lockfile pins are as committed. Recorded,
  not claimed.

## 4. Residual risks and gaps (honest, not fixed)

- **R-01 scanner escape — Medium (unchanged).** No per-scan container/
  sandbox on this VM; scanners run in-process. Mitigations that hold are
  listed in §1 (never-execute, hooks disabled, no credentials in the
  workspace, workspace deleted). A real sandbox is future work; it needs a
  host that can run containers.
- **C-API-1 OSV cache — not implemented.** No cross-scan cache with TTL;
  a re-scan re-queries OSV. Bounded by batching + per-scan dedup + the
  2-concurrent-scans limit.
- **C-SEC-2 log redaction filter — not implemented as a filter.** No
  structured logging redaction layer exists. Mitigation in place: no call
  site logs a secret value (verified by grep, §1), and Gitleaks `--redact`
  means values never enter the process. A filter is future work.
- **C-SEC-4 findings encryption at rest — not implemented.** Findings are
  protected by per-user authorisation and DB access control, not by
  field-level encryption. (GitHub OAuth tokens ARE Fernet-encrypted.)
- **C-SSRF-4 sandbox egress blocking — not applicable here.** There is no
  sandbox whose egress could be blocked; outbound calls are allow-listed
  per client instead (ssrf.py / OSV client).
- **Dependency audit remainders (§3b).** starlette 0.41.3 (FastAPI bound),
  semgrep transitives mcp/opentelemetry-api/wcmatch (semgrep-upgrade bound),
  npm audit unavailable in this sandbox. Each recorded with its reason.
- **FR-28 score override — not implemented** (triage exists; override with
  the original score kept visible does not).
- **FR-39 async report generation for >100 findings — not implemented**
  (synchronous generation).
- **Accessibility spot-check (ROADMAP §7.3) — not done.** Keyboard
  navigation / contrast of the explorer was never checked.
- **Zip-slip edge (Windows-style separators):** `..\..\evil` entries are
  rejected on POSIX only insofar as `\` is not a separator there; the
  extractor runs on Linux in every deployment path used here (VM + Docker).
  Noted, not treated as a live hole in this deployment.

## 5. Verification — full suite from a clean checkout

Clean copy: `~/workspace/vulnscope-clean-checkout/` (tree copied excluding
`node_modules`, `dist`, `__pycache__`, `data`, `.git`; backend `.env` copied
so the copy uses the same test DB credentials — same machine, same Postgres).
Fresh venv `~/workspace/.venv-vulnscope-clean`, fresh
`pip install -r backend/requirements.txt -r backend/requirements-dev.txt`,
`npm ci` from the lockfile.

```
# backend (clean copy, clean venv)
cd ~/workspace/vulnscope-clean-checkout/backend
~/workspace/.venv-vulnscope-clean/bin/python -m pytest tests/ -q
→ 82 passed in 231.14s

# frontend (clean copy, npm ci)
cd ~/workspace/vulnscope-clean-checkout/frontend
npm ci --no-audit --no-fund   → added 375 packages
npm test -- --run              → 37 passed (4 files)
npm run build                 → PASS (tsc + vite)
npx eslint src/               → 0 errors, 4 warnings (pre-existing react-refresh)
```

Main project re-run after the venv alignment (same counts, confirming the
pin changes did not break anything):

```
cd ~/workspace/vulnscope/backend
~/workspace/.venv-vulnscope/bin/python -m pytest tests/ -q
→ 82 passed in 249.97s
```

Test inventory (backend, 82): auth 16, intake 15, ingest integration 13,
migrations 1, scanners 15, prioritisation 10, reports 6 (incl. the new
purge test), authorisation 6 (new: 5 IDOR negative tests + PDF escaping).
Frontend 37: 31 Phase 1 + 6 findings helpers (Phase 4).

## 6. Documentation updated to match the implementation (dated notes)

- `docs/DATABASE.md` — "Implementation notes — Phase 5": 21 tables (7 extra
  auth tables named), `risk_scores` NUMERIC(4,2) migration, nullable
  `password_hash`, config findings under `semgrep`, reachability label
  mapping, dedup returns 201, report retention.
- `docs/ARCHITECTURE.md` — "Implementation notes — Phase 5": `partial`
  superseded, new endpoints, vite proxy, shared fix-guidance module, beat
  tasks, pin corrections, no-sandbox residual risk, no OSV cache.
- `docs/SRS.md` — D-03 and D-05 marked ADOPTED-PENDING-CONFIRMATION in the
  decision table and in a new "Implementation status notes" section, plus
  the SCAN_TIMEOUT discrepancy note and the FR-28 / FR-39 / H5-vs-NFR-05
  gaps.

## 7. Files changed (Phase 5)

- `backend/app/services/reports.py` — `esc()` on all untrusted Paragraph
  interpolations; retention docstring updated.
- `backend/app/routers/reports.py` — orphan report → 404 (authz).
- `backend/app/config.py` — `REPORT_RETENTION_DAYS = 90`.
- `backend/app/tasks.py` — `purge_old_reports` task.
- `backend/app/celery_app.py` — task route + nightly beat schedule for it.
- `backend/requirements.txt` — PyJWT 2.10.1 → 2.15.1, pydantic 2.10.4 →
  2.14.4, comment rewritten.
- `backend/tests/test_authorization.py` (new, 6 tests) —
  `tests/test_reports.py` (+1 purge test).
- Docs: this report; `docs/{DATABASE,ARCHITECTURE,SRS}.md` dated notes;
  ROADMAP §8.4 exit criteria updated; README status updated.
- Verification artefacts (not part of the project): the clean-checkout copy
  at `~/workspace/vulnscope-clean-checkout/` and the fresh venv
  `~/workspace/.venv-vulnscope-clean/`.

## 8. Not verified (unchanged from earlier phases)

- Docker `docker compose up --build`: BYPASSED per user instruction
  2026-11-26 night — code implemented, live flow not tested. (Note: the
  requirements.txt conflict fixed in §3 would have broken the Docker build;
  it is now installable, but the build itself remains untested.)
- Live GitHub OAuth: BYPASSED per user instruction 2026-11-26 night — code
  implemented, live flow not tested.
- Live SMTP: not verified (no SMTP configured).
