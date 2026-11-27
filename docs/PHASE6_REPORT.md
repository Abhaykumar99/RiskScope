# RiskScope — Phase 6 Report: Evaluation (run 2026-11-27)

Date: 2026-11-27, ~03:00–03:15 IST (2026-11-26 21:30–21:45 UTC), this VM.
Status: **EVALUATION RUN — real measured numbers.** The full results
record is in `research/RESULTS.md`; raw outputs, harness and metrics
are in `research/eval-runs/2026-11-27/`.

## 1. Go-ahead

Abhay said "Haan, evaluation chalao" on 2026-11-27 02:53 IST, after
being told in plain words that the evaluation statically scans the
project's own labelled fixtures (vuln-app and clean-app —
deliberately-vulnerable teaching apps with synthetic/fake secrets),
never executes them, only statically scans them, per
`research/EVALUATION_PLAN.md`. That go-ahead covers exactly this
evaluation. Two earlier attempts (2026-11-26 night, 2026-11-27 ~01:40
IST) were stopped without running after fixture content failed an
execution-risk check; the history is preserved in
`research/RESULTS.md` §1.

## 2. What was run, in order

1. Read `research/EVALUATION_PLAN.md`, the pre-registered
   `research/RESULTS.md` (§3 gain table, §5.1 matching rules), the
   Phase 5 report, `docs/FINAL_REPORT.md`, and the implementing
   modules (`pipeline.py`, `scoring.py`, `correlation.py`,
   `reachability.py`, the four scanner workers).
2. Verified the environment: Python 3.12.3, Node v24.22.1, Semgrep
   1.187.0, Gitleaks 8.24.3, live OSV API. PostgreSQL had been wiped
   by a VM replacement: PostgreSQL 16.15 was reinstalled by the VM's
   apt replay, the cluster started, role `riskscope` + databases
   `riskscope` / `vulnscope_test` recreated. Redis was not installed
   — it is not needed: the pipeline was driven directly via
   `run_scan_pipeline` (no uvicorn/API server, no Celery worker).
3. Wrote the evaluation harness
   (`research/eval-runs/2026-11-27/harness.py`): full pipeline
   (BL-5/AB-3) 3 timed runs per repo via `run_scan_pipeline`;
   baselines BL-1/BL-2/BL-4 via the scanner functions, 3 timed runs
   per engine per repo; ablations AB-0–AB-3 via selective calls to
   `correlate_scan` / `analyse_reachability` / `score_scan` on stored
   raw findings (fresh Scan row per configuration; the production
   pipeline has no toggle).
4. Ran the harness (~3 min). All 9 full runs `completed`; finding
   counts identical across runs (vuln-app 18/18/18, clean-app 0/0/0,
   node-app 1/1/1).
5. Fixed a harness dump bug with `repair_dump.py`: the first
   DB-derived dumps omitted OSV package/advisory fields (the Finding
   row does not carry them), which misclassified every OSV finding
   as FP. The repair re-read the already-run scans from the DB and
   re-wrote the dumps with package/version/advisory/CVE from evidence
   `raw_output`. **No scan was re-run.**
6. Computed metrics with `metrics.py` (pure computation over the
   dumps; frozen matching rules from RESULTS.md §5.1, frozen NDCG
   gain table from §3). Sanity check passed: AB-0 agrees with BL-4
   (same 20 findings, same severity sequence).
7. Ran a sensitivity check on the one NDCG judgement call (two
   correlation-merged registry findings scored possibly-reachable):
   BL-4 NDCG is 0.9540 even counted reachable, still below
   RiskScope's 0.9663.
8. Re-ran both test suites at the end: backend **82 passed**
   (229.97 s), frontend **37 passed** (4 files). No product code
   changed; no fixes needed.

## 3. Measured results (vuln-app; n = 3 repos — see §5)

| Metric | RiskScope (BL-5) | Severity-only (BL-4) |
|---|---|---|
| Precision / Recall / F1 (overall) | 0.889 / 1.000 / 0.941 (16 TP, 2 FP, 0 FN) | 0.800 / 1.000 / 0.889 (16 TP, 4 FP, 0 FN) |
| Per class P / R / F1 | Dep 1.000/1.000/1.000; SAST 0.800/1.000/0.889; Secrets 1.000/1.000/1.000; Config 0.800/1.000/0.889 | Dep 1.000/1.000/1.000; SAST 0.571/1.000/0.727; Secrets 1.000/1.000/1.000; Config 0.800/1.000/0.889 |
| Dependency FPR | 0.0 (TN = 1, mocha 10.7.0) | 0.0 (BL-2) |
| NDCG@10 | **0.9663** | 0.9225 |
| Reachable-critical in top 10 | 100% (1/1) | 100% (1/1) |
| Triage items | 18 | 20 |
| Median scan time | 9.04 s (8.63–12.20) | — |

clean-app: 0 findings everywhere (expectation held). node-app:
1 finding on every run — express 4.19.2 / CVE-2024-43796 (live OSV),
counted as FP under the frozen "clean" rule and flagged
advisory-backed (§5.1 of RESULTS.md).

## 4. Hypothesis verdicts

| ID | Verdict | Basis |
|---|---|---|
| H1 | **supported** (weak — n=1) | 100% reachable-critical in top 10; NDCG@10 0.9663 > BL-4 0.9225 |
| H2 | **not supported** | Triage 20 → 18 = 10.0% fewer (target ≥20%); distinct-problem recall 100% vs 100% |
| H3 | **supported** | Recall on frozen-reachable rows 1–6: 6/6 = 100% (target ≥90%) |
| H4 | **not supported** | Dependency FPR 0.0 vs BL-2 0.0; no corroboration-suppression mechanism exists |
| H5 | **supported** | Median 9.04 s < 300 s (and < 600 s NFR-05) |
| H6 | **not supported** | NDCG@10 0.9663 < best single-tool 1.0000 (BL-2, 6-item list); triage −10.0% < 20% |

Attribution (ablation): reachability alone (AB-1) produces the whole
NDCG gain (0.9225 → 0.9663); correlation alone (AB-2) slightly lowers
NDCG (0.9107) but cuts triage items and raises SAST precision
0.571 → 0.800. No configuration lost recall or distinct problems.

## 5. Honest limitations

- **Benchmark n = 3, not the planned 9–13.** One vulnerable repo;
  H1's reachable-critical set is n = 1; precision/recall rest on 16
  ground-truth units; H5's time budgets were never stressed (largest
  repo: 4 pinned packages). Nothing generalises beyond Node.js/React
  teaching-style apps.
- **Reviewer checks not done:** §5.4 structured reviewer check and
  the §4.3 second-reviewer label check are human-only.
- **Node-app "clean" expectation wrong** against live OSV data
  (express 4.19.2 carries CVE-2024-43796) — a labelling miss, handled
  by the frozen rule + flag, not by silent re-labelling.
- **Matching without the ±5-line test:** frozen labels carry no line
  numbers, so Semgrep/Gitleaks matching is by file + rule only.
- **Pipeline driven directly, not via HTTP API** (server down, no
  Redis); timings exclude HTTP overhead.
- **Docker + live GitHub OAuth still BYPASSED** per user instruction.
- **OSV snapshot 2026-11-26 UTC** (live API, no local snapshot);
  CVE-2020-8203 still absent from live data for lodash 4.17.20.

## 6. Files

- `research/RESULTS.md` — the results record (rewritten from the
  NOT-RUN record; §1 history + pre-registration preserved).
- `research/eval-runs/2026-11-27/` — `harness.py`, `metrics.py`,
  `repair_dump.py`, `metrics.json`, `metrics.md`, `run-log.json`,
  `run-log.md`, `environment.json`, finding-list dumps per repo per
  configuration (safe fields only), `sbom-*.json`,
  `osv-triples-*.json`, fixture ZIPs under `zips/`.
- No product code changed in this run.
