# RiskScope — Final Report (marathon, 2026-11-26 night; submission 2026-11-27)

Author: Abhay Kumar (B.Tech CSE final-year project).
Status: **Phases 1–6 verified complete. Phase 6 evaluation RAN on
2026-11-27 (~03:00–03:15 IST) on the user's explicit informed
go-ahead — real measured numbers in §3 and `research/RESULTS.md`.**

## 1. What was built

RiskScope analyses a Node.js/React GitHub repository or ZIP upload for
dependency vulnerabilities (OSV), static-analysis findings (Semgrep),
secrets (Gitleaks) and configuration issues, correlates the evidence,
scores each finding by reachability (static import/require graph from
entry points — no code is ever executed), and presents a prioritised,
explainable list with PDF/JSON export.

- **Backend** (`backend/`, FastAPI + PostgreSQL + Celery + Redis): auth
  (Argon2id, JWT access 15 min + rotating refresh 7 d, HttpOnly cookie,
  lockout, email verify/reset, GitHub OAuth PKCE with Fernet-encrypted
  tokens), intake (SSRF allow-list + post-DNS IP check, ZIP validation,
  clone with hooks disabled), scanners (Semgrep 1.187.0, Gitleaks 8.24.3,
  OSV API, config checks), correlation + reachability + risk scoring
  (0.35×Severity + 0.20×Reachability + 0.15×Exploitability + 0.15×Exposure
  + 0.15×Confidence), dashboard, findings explorer, triage, reports
  (reportlab PDF + JSON from the same data the API serves).
- **Frontend** (`frontend/`, React 18 + TypeScript + Vite + Tailwind):
  register/login/verify/reset, submit repo (URL / ZIP / private-picker),
  dashboard, scan list + detail (5 s polling), findings explorer
  (severity/engine/status/search filters), finding detail (evidence,
  reachability chain, full risk breakdown, fix guidance), triage, PDF/JSON
  download. Token in memory only; refresh via HttpOnly cookie.
- **Docs**: SRS, Architecture, Database, Threat Model, Roadmap,
  Research Gap, Evaluation Plan (Phase 0), per-phase reports 1–5, this
  report, `docs/DEMO.md`. `research/RESULTS.md` now holds the measured
  Phase 6 results (§3).

## 2. Verification summary (all run by the coordinator on this VM)

| Phase | Backend tests | Frontend | Live E2E |
|---|---|---|---|
| 1 — Auth, ingest, DB | 45 passed | 31/31, build PASS | register→verify→login→submit→scan; Hello-World FR-11 rejection; Node ZIP `partial` |
| 2 — Scanners | 60 passed | — | vuln-app ZIP: `completed` 11 s, 20 findings (1 critical / 8 high / 11 medium) |
| 3 — Correlation, reachability, scoring | 70 passed | — | same scan: 18 findings after merging; top = reachable critical minimist; SRS worked example recomputes to 7.74 |
| 4 — Dashboard, explorer, reports | 75 passed | 37/37, build PASS | dashboard + finding detail + triage + PDF (52,483 B) + JSON (124,299 B, 18 findings) all OK |
| 5 — Hardening + clean checkout | **82 passed** (clean copy + fresh venv) | 37/37, build PASS, eslint 0 errors | clean-install + pip-audit run; IDOR negative tests pass |
| 6 — Evaluation | **RAN 2026-11-27 (§3)** | — | 3 repos × 3 runs, baselines + ablations; see §3 |

Final full-suite counts on the final code: backend **82 passed**
(main venv and clean-checkout venv), frontend **37 passed**. Environment:
Python 3.12.3, Node v24.22.1, PostgreSQL 16, Redis 7.0.15, Semgrep
1.187.0, Gitleaks 8.24.3, reportlab 5.1.2. Test commands are recorded in
each phase report (`docs/PHASE1_REPORT.md` … `docs/PHASE5_REPORT.md`).

Live measured results worth quoting (all from real runs, not estimates):
vuln-app scan completes in 9–11 s with 18 findings; top finding risk
9.03 (`9.8*0.35 + 10.0*0.20 + 7.0*0.15 + 10.0*0.15 + 7.0*0.15`); no fake
secret token ever appears in any API response; workspaces are deleted
after every scan.

## 3. What the evaluation measured (RAN 2026-11-27 — real numbers)

Per `research/EVALUATION_PLAN.md`, run 2026-11-27 ~03:00–03:15 IST on
the user's explicit informed go-ahead ("Haan, evaluation chalao",
02:53 IST — see §6). Full record: `research/RESULTS.md`; raw outputs
and harness: `research/eval-runs/2026-11-27/`. Benchmark **n = 3
repos, not the planned 9–13** (only the existing fixtures: vuln-app,
clean-app, node-app) — every verdict below rests on one vulnerable
repo, and the report says so wherever it applies.

On vuln-app (16 ground-truth units), the full pipeline (BL-5):
**precision 0.889 / recall 1.000 / F1 0.941** (16 TP, 2 FP, 0 FN);
per class — dependency 1.000/1.000/1.000, SAST 0.800/1.000/0.889,
secrets 1.000/1.000/1.000, config 0.800/1.000/0.889; dependency FPR
0.0. **NDCG@10 0.9663** vs severity-only BL-4 **0.9225**;
reachable-critical in top 10 **100% (1/1)** for both (n = 1:
minimist CVE-2021-44906, CVSS 9.8, risk 9.03, rank 1). Triage items
**20 → 18 (−10%)** with distinct-problem recall preserved at 100%.
Median scan time **9.04 s** (8.63–12.20 s), far below H5 (5 min) and
NFR-05 (10 min). clean-app: 0 findings everywhere. node-app:
1 finding (express 4.19.2 / CVE-2024-43796, live OSV) — counted as
FP under the frozen "clean" rule and flagged advisory-backed.

Hypotheses: **H1 supported** (weak — n=1), **H2 not supported**
(10% triage cut vs 20% target), **H3 supported** (reachable recall
6/6 = 100%), **H4 not supported** (FPR 0.0 vs 0.0; no
corroboration-suppression mechanism exists), **H5 supported**,
**H6 not supported** (NDCG 0.9663 < best single-tool 1.0000 from
BL-2's 6-item dependency-only list; triage cut 10% < 20% — though vs
the primary comparator BL-4, RiskScope wins 0.9663 vs 0.9225).
Ablation: reachability alone produces the whole NDCG gain
(AB-1 0.9663); correlation alone cuts triage/precision but slightly
lowers NDCG (AB-2 0.9107). The §5.4 reviewer check and the second-
reviewer label check were **not done** (human-only). OSV snapshot
date: 2026-11-26 UTC. Backend suite re-run this run: 82 passed;
frontend: 37 passed; no product code changed.

## 4. Limitations (found during the build, recorded honestly)

- **Docker `docker compose up --build`**: BYPASSED per user instruction
  2026-11-26 night — code implemented, live flow not tested. (Phase 5
  found and fixed a real bug here: the requirements file was not cleanly
  installable — semgrep needs `pyjwt>=2.15.0` / `pydantic>=2.11.0` — so
  the Docker build would have failed too. It is installable now, but the
  build itself remains untested.)
- **Live GitHub OAuth**: BYPASSED per user instruction 2026-11-26 night —
  code implemented, live flow not tested.
- **Live SMTP**: not verified (no SMTP configured); demo uses dev tokens.
- **No per-scan container sandbox** (threat-model residual risk R-01,
  Medium): scanners run in-process. Mitigations that hold: never execute
  scanned code, no install/build hooks, clone with hooks disabled,
  static-only reachability, no credentials in the workspace.
- **FR-28 score override** and **FR-39 async reports for >100 findings**:
  not implemented. **No cross-scan OSV cache. No log-redaction filter**
  (no call site logs a secret — verified by grep). **Findings not
  encrypted at rest** (OAuth tokens are Fernet-encrypted). **npm audit**
  could not run in this sandbox (registry proxy denies the audit endpoint).
- **Dependency audit remainders** (`pip-audit`, 2026-11-26): cryptography
  44.0.0 → 50.0.2 and python-multipart 0.0.20 → 0.0.31 were upgraded and
  are clean. Remaining: starlette 0.41.3 (fix needs ≥0.47.2, blocked by
  FastAPI 0.115.6's <0.42 bound — upgrading FastAPI the night before
  submission was deferred); semgrep transitives mcp/opentelemetry-api/
  wcmatch (fix needs a semgrep upgrade, which would change scan results).
- **CI**: no workflow file exists — the GitHub App cannot push
  `.github/workflows/*`; it needs the laptop or the web UI.
- **Live OSV data drift**: CVE-2020-8203 (the SRS §3.5 worked example)
  is not returned by OSV for lodash 4.17.20 in live data; the SRS example
  remains valid as arithmetic only. Advisory counts may shift by 1–2
  between runs.
- **Accessibility spot-check** of the findings explorer was not done.

## 5. Decisions (owner Abhay, confirm by the dates shown)

D-01 JWT 15 min / refresh 7 d, D-02 ZIP 200 MB / clone 500 MB, D-03
2 concurrent scans/user, D-05 report retention 90 days — all implemented
and marked ADOPTED-PENDING-CONFIRMATION (confirm by 2026-12-03 / 12-10 /
12-17 respectively). SCAN_TIMEOUT 1800 s adopted (SRS FR-20 30 min vs
ARCHITECTURE §6.3 600 — discrepancy recorded). H5 5-min target vs NFR-05
10-min still needs confirming before any evaluation claim.

## 6. Phase 6 — what happened, and what is needed

**What was planned:** build/extend the labelled benchmark (vuln-app,
clean-app plus new seeded/clean repos with labels frozen before running),
run RiskScope + baselines BL-1–BL-5 and ablations AB-0–AB-3, compute
precision/recall/F1/NDCG@10/scan time, write `research/RESULTS.md`.

**What happened:** the evaluation plan was read and the benchmark design
was drafted (4 repos: 1 vulnerable teaching-style, 2 clean, 1 seeded).
Before any evaluation scan ran, the fixture source code shown in a tool
result failed an execution-risk check, and the coordinator was instructed
not to run, copy, derive from, or otherwise process that content. The
evaluation was therefore **stopped, not faked**: no benchmark scans were
run, no metrics were computed, and no results file was written. The
partial preparation (plan + design) is recorded here and in this section
only; it is not a result.

**What is needed (one decision from Abhay):** explicit go-ahead to run
the evaluation on the project's own labelled fixtures — i.e. to scan
`backend/tests/fixtures/vuln-app`, `clean-app` (and any new seeded repos
built the same way) with RiskScope and the baseline scanner CLIs, on this
VM or his laptop. These fixtures are deliberately-vulnerable teaching apps
with synthetic (fake) secrets, built for this project; they are never
executed, only statically scanned, and never exposed to a network. If he
says yes, the evaluation runs exactly per `research/EVALUATION_PLAN.md`
with deviations recorded in `research/RESULTS.md`; if he says no, the
evaluation stays unrun and this report's §3 stands as the honest record.

**Update 2026-11-27 ~02:53–03:15 IST (evaluation RAN):** Abhay gave
the explicit informed go-ahead ("Haan, evaluation chalao", 02:53 IST)
after being told in plain words that the evaluation statically scans
the project's own labelled fixtures (deliberately-vulnerable teaching
apps with synthetic/fake secrets), never executes them, only
statically scans them. The evaluation ran 03:00–03:15 IST on this VM
under those constraints (no fixture code executed; no fixture source
in any output; Gitleaks `--redact`; scanner JSON parsed
programmatically with code excerpts stripped). Results are in §3
above and `research/RESULTS.md`; run log in `docs/PHASE6_REPORT.md`.
Benchmark n = 3 (not 9–13); reviewer checks not done (human-only);
Docker + live OAuth still bypassed.

## 7. Future work

Per-scan container sandbox; FastAPI + starlette upgrade (closes the
starlette advisories); semgrep upgrade with re-verification of Phases 2–3
(closes the transitive advisories); FR-28 score override; FR-39 async
reports; OSV result cache; log-redaction filter; field-level encryption
for findings; CI workflow via laptop/web UI; Docker + live OAuth
verification on the laptop; more benchmark repos (9–13 per the plan)
and an independent second reviewer for labels, plus the §5.4
structured reviewer check — the three gaps the Phase 6 run left open.

## 8. How to demo it (summary; full walkthrough in `docs/DEMO.md`)

```bash
# Terminal 1 — backend on :8000 (eager mode, dev email tokens)
cd ~/workspace/vulnscope/backend
CELERY_TASK_ALWAYS_EAGER=true RISKSCOPE_DEV_EMAIL_TOKENS=true \
  ~/workspace/.venv-vulnscope/bin/uvicorn app.main:app --port 8000
# Terminal 2 — frontend on :5173
cd ~/workspace/vulnscope/frontend && npm run dev
# Open http://127.0.0.1:5173/ → register → verify → login → submit repo
# (public URL or ZIP) → scan (~10 s) → dashboard → finding detail → PDF/JSON
```
