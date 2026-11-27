# RiskScope — Phase 3 Report: Correlation + Reachability + Prioritisation

**Date:** 2026-11-26 (night, marathon run — submission 2026-11-27)
**Status:** complete on this VM.

## 1. What was built

- **Correlation** (`services/correlation.py`, FR-21/FR-22): same file +
  line, different SAST rules merge into one finding with combined
  evidence (survivor = highest severity, ties → vendored `riskscope.*`
  rule wins); a `correlation` evidence row records the merged rule ids.
  Same rule+location was already deduped at persist time by fingerprint.
  Same package+vulnerability across engines is a documented no-op guard
  (OSV is the only engine reporting package vulnerabilities today).
- **Reachability** (`services/reachability.py`, FR-23/FR-24/FR-25):
  static import/require graph from entry points (`package.json` main,
  `src/index.*`, `src/app.*`, `src/main.*`, `src/server.*`, `bin/*`);
  BFS over local imports. Labels: dependency imported by a reachable
  file → `reachable` (chain recorded); imported only by unreachable
  files → `possibly-reachable`; transitive dep of a reachable package →
  `possibly-reachable`; never imported (dev-only) → `unreachable`.
  SAST findings: file in the reachable set → `reachable`, else
  `possibly-reachable` (dynamic loading cannot be ruled out — SAST
  findings are never labelled `unreachable` here).
- **Scoring** (`services/scoring.py`, FR-26/FR-27/FR-29): the SRS §3.5
  formula exactly, weights 0.35/0.20/0.15/0.15/0.15, formula version
  `1.0`. Every input derivation is documented in the module. The full
  breakdown (5 inputs + sources + formula + worked computation) is
  stored in `risk_scores.breakdown` and served by the API, so any score
  recomputes by hand. Lists default to risk-score descending (FR-29).
- **API:** `GET /scans/{id}/findings` and
  `GET /organizations/{org_id}/findings` are risk-ordered with
  severity/scanner/status/search filters;
  `GET /findings/{id}` returns evidence + risk breakdown + reachability
  chain; `PATCH /findings/{id}` implements triage (FR-34, Analyst/Admin
  only, audited).

## 2. Tests

```
cd ~/workspace/vulnscope/backend
~/workspace/.venv-vulnscope/bin/python -m pytest tests/ -q
→ 70 passed in 118.01s (60 Phase 1+2 + 10 new Phase 3 tests)
```

New tests (`tests/test_prioritisation.py`, 10): worked example
recomputes to **7.74**; reachability flip moves the score by exactly
**1.8**; reachable ranks above identical unreachable; band boundaries;
weights sum to 1.0; reachability graph on `vuln-app` (lodash/minimist
reachable, mocha unreachable, `src/utils.js` correctly NOT reachable —
nothing imports it); pipeline E2E (20 findings → 18 after merge,
all scored, list risk-ordered, top = reachable critical minimist);
breakdown recomputability for the top 5 findings; triage + audit;
triage rejects bad status and Viewers (403).

## 3. Live verification (coordinator, this VM, 2026-11-26 ~19:30 IST)

Live pipeline E2E (uvicorn :8001, eager Celery, real Postgres):
`vuln-app` ZIP scan **`completed` in 9 s, 18 findings**
(6 OSV, 10 Semgrep, 2 Gitleaks), top finding the reachable critical
minimist advisory. Workspace cleaned.

## 4. Honest findings / limitations

- **Risk-score precision migration (real bug found by the tests):**
  `DATABASE.md` defined `risk_scores.final_score` as `Numeric(4,1)`,
  which silently rounded stored scores (9.03 → 9.0) away from the
  displayed breakdown inputs, breaking FR-27 recomputability. Fixed
  with Alembic migration `7c1d4e9a02b1` widening `base_score`,
  `exploitability_score`, `final_score` to `Numeric(4,2)`; verified
  applying cleanly on a fresh DB (`alembic upgrade head` →
  `7c1d4e9a02b1 (head)`, columns `NUMERIC(4,2)`) and on the app DB.
- **Reachability schema divergence:** the `reachability_status`
  column's check constraint allows only `reachable` / `unreachable` /
  `unknown`, not the SRS label `possibly-reachable`. The SRS label is
  stored as JSON in `analysis_detail` and the API serves that label;
  the column maps `possibly-reachable` → `unknown`. Recorded for the
  Phase 5 doc update.
- **FR-28 (score override) is NOT implemented** — recorded as a gap,
  not faked. The triage endpoint changes status only.
- **Reachability is approximate by design:** regex-based import
  parsing (comments stripped best-effort; dynamic `require(variable)`
  and re-exports are not tracked); the lockfile does not record which
  parent pulls in a transitive dependency, so transitive reachability
  is `possibly-reachable`, never proven. All of this is labelled in the
  output, not hidden.
- **Exploitability inputs are heuristic, not measured:** public-exploit
  detection is advisory-reference based (no EPSS feed is queried);
  CVSS vector AV:N/PR:N → 7, otherwise 4 for OSV findings. Recorded in
  `scoring.py` so a reviewer can see exactly what each number means.

## 5. Files changed (Phase 3)

- New: `backend/app/services/reachability.py`,
  `backend/app/services/correlation.py`,
  `backend/app/services/scoring.py`,
  `backend/tests/test_prioritisation.py`,
  `backend/alembic/versions/7c1d4e9a02b1_risk_score_two_decimals.py`
- Changed: `backend/app/services/pipeline.py` (calls
  correlate → reachability → score), `backend/app/models/findings.py`
  (`Numeric(4,2)`), `backend/app/routers/scans.py` (risk ordering +
  score in serialiser), `backend/app/routers/findings.py` (rewritten:
  detail + triage), `backend/tests/fixtures/vuln-app/LABELS.md`
  (utils.js reachability note)
