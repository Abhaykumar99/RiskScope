# RiskScope — Phase 2 Report: Scanners (Semgrep, Gitleaks, OSV)

**Date:** 2026-11-26 (night, marathon run — submission 2026-11-27)
**Status:** complete on this VM (all engines run live; see §4 for the one
honest limitation — the Docker image build itself is bypassed with Docker).

## 1. What was built

Full scan pipeline (`backend/app/services/pipeline.py`):
`ingest (clone/extract + FR-11) → Semgrep → Gitleaks → OSV → config checks
→ persist → cleanup`. The Phase 1 "partial — scanners not yet
implemented" terminal state is superseded: a successful scan now ends
`completed`; a scan with a failed engine ends `partial` with the failed
engines named in `error_message` (FR-19, NFR-09).

| Engine | Module | Version (pinned) | Notes |
|---|---|---|---|
| Semgrep | `services/semgrep_scanner.py` | **1.187.0** (pip) | Registry ruleset `p/javascript` + vendored `semgrep_rules.yaml` (riskscope-js-1.0, 4 rules: eval, innerHTML, weak-crypto, command-injection). Registry unreachable → vendored-only fallback, recorded in the scan. |
| Gitleaks | `services/gitleaks_scanner.py` | **8.24.3** (binary, `backend/tools/gitleaks`; Dockerfile downloads the release asset, SHA-256 verified) | Full git history for clones; tree-only (`--no-git`) for ZIPs. Runs with `--redact`, so a secret value never reaches our process. Exit 1 = leaks found (success), not failure. |
| OSV | `services/osv_scanner.py` | `api.osv.dev/v1` (HTTPS API, no binary) | SBOM from `package.json` + `package-lock.json` / `yarn.lock` / `pnpm-lock.yaml` (direct + transitive). `querybatch` + per-vuln `GET /v1/vulns/{id}` for full details. |
| Config (FR-18) | `services/config_scanner.py` | `riskscope-config-1.0` | Pure-Python checks: install hooks, unpinned deps, CI `--force`/`--legacy-peer-deps`, Dockerfile `:latest` / `USER root`, committed `.env`. Stored under scanner `semgrep` with `config/<check>` rule ids (findings-table constraint allows only the 3 engine values). |

Common schema (`services/scanners.py`): `RawFinding` + `ScannerResult`
(status completed/failed/timed_out/unavailable, version, duration),
fingerprint dedup (FR-22), `persist_findings` / `persist_dependencies`.
Per-scanner timeout 600 s (ARCHITECTURE §6.3); whole-scan budget 1800 s
(SRS FR-20). No repository code is ever executed (C-01).

Two real bugs found and fixed by live smoke-testing (not by review alone):
- **OSV `querybatch` returns minimal vuln objects** (id + modified only —
  no severity, summary, aliases, fixed version). The worker now fetches
  full details per vuln id. A failed detail fetch leaves that vuln
  minimal (severity defaults to medium), never a fabricated CVSS.
- **OSV severity scores are CVSS vector strings, not numbers**
  (`"CVSS:3.1/AV:N/AC:H/..."`). A CVSS v3.1 base-score calculator was
  implemented (`cvss_v3_score`, verified against the published 7.4 for
  CVE-2020-8203); GHSA advisories with only a CVSS_V4 vector fall back
  to the textual `database_specific.severity` mapping
  (CRITICAL 9.0 / HIGH 7.5 / MODERATE 5.0 / LOW 2.5).
- Also fixed: relative file paths were mangled to bare filenames by
  `Path.relative_to` in both normalisers; Dockerfile findings were
  duplicated by overlapping `glob` + `rglob`.

## 2. Tests

```
cd ~/workspace/vulnscope/backend
~/workspace/.venv-vulnscope/bin/python -m pytest tests/ -q
→ 60 passed in 86.04s (45 Phase 1 + 15 new Phase 2 tests)
```

New tests (`tests/test_scanners.py`, 15): pinned-sample normaliser
tests (Semgrep / Gitleaks / OSV), CVSS calculator known vectors,
SBOM parsing, config checks, live Semgrep/Gitleaks/OSV runs on the
fixtures, full pipeline E2E on the seeded vulnerable ZIP and the clean
ZIP, one-engine-failing → `partial` (OSV), Semgrep timeout → `partial`.

Fixtures (`backend/tests/fixtures/`):
- `vuln-app/` — seeded vulnerable app with frozen labels
  (`vuln-app/LABELS.md`): lodash 4.17.20, minimist 1.2.5, `eval`,
  `innerHTML`, MD5, `exec`, fake Slack token + fake RSA key (both
  synthetic/fabricated — NOT real credentials), `postinstall` hook,
  `FROM node:latest` + `USER root`, CI `npm install --force`.
- `clean-app/` — express 4.21.2 only; 0 findings.

## 3. Live verification (coordinator, this VM, 2026-11-26 ~19:00 IST)

Live pipeline E2E (uvicorn :8001, eager Celery, real Postgres):
register → verify → login → ZIP upload of `vuln-app` → scan
**`completed` in 11 s**, `scanner_versions`
`{semgrep 1.187.0, gitleaks 8.24.3, osv api.osv.dev/v1,
config riskscope-config-1.0}`, **20 findings**
(12 Semgrep: 4 vendored + 3 registry + 5 config; 6 OSV; 2 Gitleaks),
severities 1 critical / 8 high / 11 medium. Workspace cleaned after
the scan. The fake Slack token appears nowhere in any API response
(C-05 verified live, not just in unit tests).

Gitleaks git-history check (live): a secret committed and then deleted
from the working tree is still found via history (commit recorded in
the evidence).

## 4. Honest findings / limitations

- **CVE-2020-8203 is NOT in live OSV data for lodash 4.17.20**
  (2026-11-26). The SRS §3.5 worked example uses it, and it remains
  valid as an arithmetic example (the calculator reproduces its
  published 7.4), but OSV currently returns 4 other lodash advisories
  for 4.17.20 (CVE-2020-28500, CVE-2021-23337, CVE-2025-13465,
  CVE-2026-4800) and the fixture labels + tests assert those, not
  CVE-2020-8203. The reason is unknown (possibly superseded/withdrawn
  in GHSA data) and is recorded as unknown, not explained away.
- **No lodash 4.17.x version is advisory-free** in live OSV data
  (4.17.21 and 4.17.23 both carry current advisories), so the clean
  fixture uses express 4.21.2 only. OSV data drifts; the evaluation
  (Phase 6) records the snapshot date with every number.
- **Gitleaks `--redact` trade-off:** with `--redact`, the stored secret
  preview is `REDA***` (the value never reaches our process) rather
  than the first 4 real characters. This is stricter than the SRS
  "first 4 characters" wording and is a deliberate defence-in-depth
  choice; the normaliser still truncates to 4 chars for any value it
  does receive (pinned-sample test).
- **Docker image build: BYPASSED per user instruction 2026-11-26 night
  — code implemented, live flow not tested.** The Dockerfile now
  installs Semgrep (via requirements.txt) and Gitleaks (release asset,
  SHA-256 `9991e0b2903da4c8f6122b5c3186448b927a5da4deef1fe45271c3793f4ee29c`),
  but `docker build` / `docker compose up` cannot run on this VM.
- **Semgrep dependency note:** `pip install semgrep` pulled
  `starlette 1.10.0` (incompatible with FastAPI 0.115.6); starlette is
  pinned back to 0.41.3 in `requirements.txt` and Semgrep still works
  (verified). Residual `pip check` note: `sse-starlette 3.7.1` wants
  starlette ≥ 0.49.1 (only used by Semgrep's app-server path).
- **VM replacement during this phase:** the VM was replaced mid-run
  (~18:44 IST); system packages (PostgreSQL, Redis) were gone and the
  cluster was fresh. Home directory + venv + all code survived.
  Postgres 16 + Redis were reinstalled via the VM's apt replay,
  cluster restarted, role `riskscope` + DBs recreated, `alembic
  upgrade head` re-run (22 tables), and the full suite re-run green
  (60 passed). No code was lost.
- **OSV API reachability quirk:** raw `httpx` with default env fails
  in this sandbox (unparseable `[::1]` in `NO_PROXY`); the OSV client
  builds its client with `trust_env=False` + explicit proxy, like
  `services/ssrf.py`. Recorded in `docs/PHASE1_REPORT.md` §3.6 too.

## 5. Files changed (Phase 2)

- New: `backend/app/services/scanners.py`, `semgrep_scanner.py`,
  `semgrep_rules.yaml`, `gitleaks_scanner.py`, `osv_scanner.py`,
  `config_scanner.py`, `pipeline.py`, `backend/app/services/../tools/gitleaks`
  (binary 8.24.3), `backend/tests/test_scanners.py`,
  `backend/tests/fixtures/vuln-app/`, `backend/tests/fixtures/clean-app/`
- Changed: `backend/app/tasks.py` (task now runs the full pipeline),
  `backend/app/routers/scans.py` (findings endpoint returns real rows),
  `backend/requirements.txt` (semgrep 1.187.0, reportlab 5.1.2,
  starlette 0.41.3), `backend/Dockerfile` (Gitleaks install),
  `backend/tests/test_ingest_integration.py` (Phase 1 partial
  assertions superseded), `backend/tests/fixtures/clean-app/` (lodash
  removed — see §4)
