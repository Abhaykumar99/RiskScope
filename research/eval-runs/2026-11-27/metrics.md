# Phase 6 metrics summary — 2026-11-27 (OSV snapshot 2026-11-26 UTC / 2026-11-27 IST)

Computed by `metrics.py` from the JSON dumps in this directory.
Ground truth and matching rules: frozen in `research/RESULTS.md` §5.1
and `metrics.py` (LABELS.md rows 1–10; OSV ground truth = live-OSV
triples at the snapshot date). n = 3 repos (1 vulnerable, 2 clean) —
the plan's 9–13 target was NOT met; see RESULTS.md §9.

## vuln-app (SEED-B, 16 ground-truth units: 6 OSV triples, 4 SAST, 2 secrets, 4 config)

### Detection accuracy — VulnScope full (BL-5 / AB-3), 18 findings

| Class | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| Dependency (OSV) | 6 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| SAST (Semgrep) | 4 | 1 | 0 | 0.800 | 1.000 | 0.889 |
| Secrets (Gitleaks) | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Config | 4 | 1 | 0 | 0.800 | 1.000 | 0.889 |
| **Overall** | **16** | **2** | **0** | **0.889** | **1.000** | **0.941** |

Ungrouped (BL-4 / AB-0), 20 findings: overall P 0.800 / R 1.000 / F1 0.889
(SAST P 0.571, 3 registry FPs; config P 0.800, 1 FP). Correlation removed
2 duplicate SAST findings and raised SAST precision 0.571 → 0.800 with
no recall loss. The 2 remaining FPs are `config/committed-env` (.env —
not a labelled config item) and one surviving registry rule
(`javascript.express.security.injection.raw-html-format`).

Dependency FPR: 0.0 for both VulnScope and BL-2 (TN = 1 non-vulnerable
pinned package, mocha 10.7.0; 0 FPs). Live OSV triples (6) agree exactly
with LABELS.md's 5 expected + express CVE-2024-43796 (noted in LABELS.md
as possible; TP under the plan §4.2 live-ground-truth rule).

### Prioritisation (vuln-app)

| Config | Triage items | NDCG@10 | Reachable-critical in top 10 |
|---|---|---|---|
| BL-1 Semgrep alone | 7 | 0.9617 | 0/1 (no OSV findings) |
| BL-2 OSV alone (= BL-3) | 6 | 1.0000 | 1/1 (100%) |
| BL-4 severity-only | 20 | 0.9225 | 1/1 (100%) |
| AB-0 (no reach, no corr) | 20 | 0.9225 | 1/1 |
| AB-1 (reach only) | 20 | 0.9663 | 1/1 |
| AB-2 (corr only) | 18 | 0.9107 | 1/1 |
| **AB-3 / BL-5 VulnScope** | **18** | **0.9663** | **1/1 (100%)** |

Reachable-critical set has n = 1 (minimist CVE-2021-44906, CVSS 9.8,
frozen-reachable, risk 9.03, rank 1 in both VulnScope and BL-4) — the
100% figure is weak evidence on its own; the NDCG gap is the stronger
signal. Sensitivity: if the two correlation-merged registry findings
are counted reachable (their file src/index.js is reachable) instead of
possibly-reachable, BL-4 NDCG is 0.9540, still below VulnScope 0.9663.

Attribution: reachability alone (AB-1) produces the whole NDCG gain
(0.9225 → 0.9663); correlation alone (AB-2) slightly lowers NDCG
(0.9107) but cuts triage items and raises precision. AB-0 agrees with
BL-4 (same 20 findings; same severity sequence — sanity check passed).

Top 10 (VulnScope): minimist critical 9.03; lodash GHSA-r5fr 8.43;
lodash GHSA-xxjr 7.88; vulnscope.eval 7.77; vulnscope.xss-innerhtml 7.77;
lodash GHSA-35jh 7.67; lodash GHSA-29mw 7.45; express GHSA-qw6h 7.35;
private-key 7.22; slack-bot-token 7.22.

### Scan times (median of 3 runs; range)

| Repo | VulnScope full | Semgrep | Gitleaks | OSV | Config |
|---|---|---|---|---|---|
| vuln-app | 9.04 s (8.63–12.20) | 6.29 s | 0.99 s | 1.59 s | 0.00 s |
| clean-app | 7.23 s (7.14–7.57) | 6.27 s | 1.00 s | 0.48 s | 0.00 s |
| node-app | 7.77 s (7.66–7.81) | 6.02 s | 1.04 s | 0.70 s | 0.00 s |

All far below H5 (300 s) and NFR-05 (600 s). Semgrep dominates (~6 s,
registry fetch). All 9 full runs `completed`; 0 findings lost between
runs (18/18/18, 0/0/0, 1/1/1).

## clean-app — 0 findings on every run and baseline (precision/recall undefined, 0 FP)

## node-app — 1 finding on every run: express 4.19.2, CVE-2024-43796 (live OSV)

Counted as FP under the frozen "no known finding expected" rule
(precision 0.0, recall undefined), flagged advisory-backed: under the
plan §4.2 live-OSV ground-truth rule it would be a TP, and the
fixture's pinned express version is genuinely advisory-carrying — the
"clean" expectation does not hold against live OSV data. Dependency
FPR on node-app is degenerate (TN = 0, FP = 1 → 1.0) and is not quoted
as a finding. Human manual review of this case was not done.

## Hypotheses

| ID | Verdict | Basis |
|---|---|---|
| H1 | **supported** (weak: n=1) | 100% reachable-critical in top 10 (≥70%); NDCG@10 0.9663 > BL-4 0.9225 |
| H2 | **not supported** | Triage 20 → 18 = 10.0% fewer (target ≥20%); distinct-problem recall 100% vs 100% (preserved) |
| H3 | **supported** | Recall on frozen-reachable rows 1–6: 6/6 = 100% (target ≥90%) |
| H4 | **not supported** | Dependency FPR 0.0 vs BL-2 0.0 (target ≥15 pp lower); no corroboration-suppression mechanism exists — confidence only feeds the risk score |
| H5 | **supported** | Median 9.04 s < 300 s (and < 600 s NFR-05) |
| H6 | **not supported** | NDCG@10 0.9663 < best single-tool baseline 1.0 (BL-2, 6-item dependency-only list); triage cut 10.0% < 20%. Note: vs the primary comparator BL-4 (same 20 findings) VulnScope wins 0.9663 vs 0.9225, and vs BL-1 0.9663 vs 0.9617 |
