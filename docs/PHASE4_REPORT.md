# RiskScope — Phase 4 Report: Dashboard, Findings Explorer, Reports

Date: 2026-11-26 (night marathon). Status: **VERIFIED complete**.

## What was built

### Backend
- `app/routers/dashboard.py` (new) — `GET /organizations/{org_id}/dashboard` (FR-31):
  totals, findings by severity and by risk band, top 10 riskiest findings,
  scan history (latest 10), latest scan per repository, scans by status, and a
  `degraded` list (repo names from partial scans, parsed from the scan
  `error_message` — best-effort, noted as fragile).
- `app/routers/reports.py` (rewritten) — `POST /scans/{id}/reports`
  `{format: pdf|json}` → 201 (409 if the scan is not completed/partial, 422 bad
  format, 500 if generation failed), `GET /scans/{id}/reports`,
  `GET /reports/{id}`, `GET /reports/{id}/download` (FileResponse, audit-logged).
- `app/services/reports.py` — `build_report_data` reads the SAME data the API
  serves (via `routers.findings._finding_detail`), so the PDF/JSON and the UI
  can never disagree. `generate_pdf_bytes` via **reportlab 5.1.2** (chosen:
  installs here, no system deps; weasyprint was not attempted — it needs
  system libraries this VM lacks). `pageCompression=0` so the PDF text layer
  is searchable in raw bytes. `generate_json_bytes` (report_schema_version 1).
  `create_report` writes under `DATA_DIR/reports/` with a Report row
  (status ready/failed).
- `app/services/fix_guidance.py` (new) — `_fix_guidance` moved out of
  `reports.py` into a shared module so the finding-detail API and the PDF
  show identical guidance. Fixed versions come from OSV evidence only — a
  version number is never invented.
- `app/routers/findings.py` — `GET /findings/{id}` now also returns
  `fix_guidance`.
- `app/routers/scans.py` — added `GET /scans` (global list, newest first, the
  caller's orgs, limit 100). The Phase 1 frontend already fell back to
  per-repo lists on 404; the endpoint now exists.
- `app/main.py` — dashboard router included.

### Frontend
- `src/types/findings.ts` (new) — Finding, FindingDetail (evidences,
  risk_breakdown, reachability, fix_guidance), DashboardData, ReportInfo.
- `src/api/findings.ts` (new) — listScanFindings, listOrgFindings,
  getFinding, triageFinding.
- `src/api/dashboard.ts` (new) — listMyOrganizations, getDashboard,
  generateReport, listReports, downloadReport (blob download with the
  in-memory bearer token).
- `src/lib/findings.ts` + `src/lib/findings.test.ts` (new) — pure
  filter/sort helpers (severity, risk band, engine, status, search;
  risk-descending sort with unscored last) with 6 unit tests.
- `src/pages/Dashboard.tsx` (new) — `/` route: severity counts, top 10
  riskiest, scan history, degraded banner, risk-band totals.
- `src/pages/ScanDetail.tsx` (rewritten) — the Phase 1 "findings arrive in
  Phase 2" banner is gone. Now: status timeline + scan details, reports
  section (generate PDF/JSON, download list), findings explorer (filters:
  severity, engine, status, search; risk-ordered list), finding detail panel
  (evidence list, reachability chain, full risk-breakdown table with the
  recomputable computation string, fix guidance, triage buttons
  confirmed / false positive / resolved).
- `src/App.tsx` — `/` now renders the Dashboard (protected); nav adds
  "Dashboard"; footer updated (no longer claims findings "arrive later").
- `vite.config.ts` — added `server.proxy: { '/api': 'http://localhost:8000' }`
  (dev proxy; the Docker frontend uses nginx for the same job). This closes
  the Phase 1 cleanup item "vite.config.ts has no server.proxy".

## Verification (all run by the coordinator, 2026-11-26 night)

### Backend test suite
```
cd ~/workspace/vulnscope/backend && ~/workspace/.venv-vulnscope/bin/python -m pytest tests/ -q
→ 75 passed in 157.16s (0:02:37)  [70 Phase 3 + 5 new in tests/test_reports.py]
```
New tests: dashboard counts match API, JSON report matches API findings,
PDF is a real PDF with findings, report rejects bad format / incomplete scan,
global scan list exists. One test bug found and fixed during the run: the PDF
test asserted the report list total == 2, but that test's scan only ever has
its own single report (the JSON report lives in a different test's scan) —
assertion corrected to 1; the PDF itself was always fine (5,180 bytes,
`%PDF-`, contains "minimist" and "RiskScope").

### Frontend
```
cd ~/workspace/vulnscope/frontend && npm test -- --run   → 37 passed (4 files)  [31 Phase 1 + 6 new findings helpers]
npm run build                                            → PASS (tsc + vite, 223.37 kB JS)
npx eslint src/                                          → 0 errors, 4 warnings (pre-existing react-refresh/only-export-components)
```
Two build failures fixed on the way: `EmptyState` takes `{title, children,
action}`, not `{title, body, actionLabel, actionTo}` (Dashboard + ScanDetail
usages corrected).

### Live E2E (real Postgres, eager Celery, dev email tokens, :8001)
`bash ~/workspace/e2e-p4.sh` → **E2E P4 ALL OK**:
- vuln-app ZIP scan `completed` in 10 s, 18 findings.
- Dashboard: repos 1, scans 1, findings 18; by severity {critical 1, high 7,
  medium 10}; by band {critical 1, high 9, medium 8}; top 10 risk-ordered
  (9.03 GHSA-xvch-5gv4-984h, 8.43, 7.88…); degraded [].
- Finding detail (top finding): risk 9.03 critical, breakdown
  `9.8*0.35 + 10.0*0.20 + 7.0*0.15 + 10.0*0.15 + 7.0*0.15 = 9.03`,
  fix guidance "Upgrade minimist from 1.2.5 to 0.2.4 or later.", 1 evidence,
  reachability: reachable.
- Triage PATCH → `confirmed`.
- PDF report 52,483 bytes (`%PDF-`, contains findings); JSON report 124,299
  bytes, schema version 1, 18 findings.
- Global scan list returns the scan.
- The earlier `bash ~/workspace/e2e-p2.sh` re-run on the same server also
  passed (18 findings, no fake token in any response, workspaces cleaned).

### Frontend live (vite dev, :5173)
- `/` and `/login` return 200.
- Vite proxy verified: `POST /api/v1/auth/login` through :5173 reaches the
  backend on :8000 and returns FastAPI's own
  `{"detail":"Invalid email or password"}`. (Note: `/api/v1/health` and
  `/api/v1/openapi.json` correctly 404 — those live at the root, not under
  `/api/v1`.)

## Gaps / honest notes
- FR-39 async queueing for reports over 100 findings is NOT implemented —
  generation is synchronous (a >100-finding report will take seconds in the
  request; recorded as a gap, not a failure).
- The dashboard `degraded` list parses `error_message` text — best-effort;
  a structured degraded-engines field would be more robust.
- `GET /scans` returns a bare JSON list, not a `{total, items}` page (the
  frontend's `asList` handles both shapes; the E2E script was fixed to
  accept a list).
- Docker `docker compose up --build`: BYPASSED per user instruction
  2026-11-26 night — code implemented, live flow not tested.
- Live GitHub OAuth: BYPASSED per user instruction 2026-11-26 night — code
  implemented, live flow not tested.
- Live SMTP: not verified (no SMTP configured).

## Files changed (Phase 4)
Backend: `app/routers/dashboard.py` (new), `app/routers/reports.py`
(rewritten), `app/routers/scans.py` (+GET /scans), `app/routers/findings.py`
(+fix_guidance), `app/services/reports.py` (rewritten, _fix_guidance moved
out), `app/services/fix_guidance.py` (new), `app/main.py` (router),
`tests/test_reports.py` (5 tests).
Frontend: `src/types/findings.ts`, `src/api/findings.ts`,
`src/api/dashboard.ts`, `src/lib/findings.ts`, `src/lib/findings.test.ts`,
`src/pages/Dashboard.tsx` (new), `src/pages/ScanDetail.tsx` (rewritten),
`src/App.tsx`, `vite.config.ts`.
Scripts: `~/workspace/e2e-p4.sh` (new live E2E for Phase 4 endpoints).
Docs: this report; ROADMAP §7.4 exit criteria updated; README status updated.
