# RiskScope — Evaluation Results

| Field | Value |
|---|---|
| Project | RiskScope — B.Tech Final-Year Cybersecurity Project |
| Author | Abhay Kumar |
| Phase | Phase 6 — Evaluation |
| Status | **EVALUATION RUN 2026-11-27 (~03:00–03:15 IST). Real measured numbers below.** |
| Plan | [research/EVALUATION_PLAN.md](EVALUATION_PLAN.md) (§2 hypotheses H1–H6, §4 benchmark, §5 metrics, §6 baselines, §7 ablation, §11 reporting) |
| Run date | 2026-11-27 ~03:00–03:15 IST (2026-11-26 21:30–21:45 UTC), this VM |
| Run by | Phase 6 evaluation worker (this VM; user gave explicit informed go-ahead 2026-11-27 02:53 IST — see §1.2) |
| OSV snapshot date | **2026-11-26 UTC / 2026-11-27 IST** (live OSV API; no local snapshot) |

> **Read first.** The evaluation **ran**. Every metric in §5–§6 is a
> measurement from the runs in `research/eval-runs/2026-11-27/` (raw
> finding lists, harness, run log, `metrics.json`). The headline
> result: on the one labelled vulnerable repo, RiskScope's full
> pipeline reaches **precision 0.889 / recall 1.000 / F1 0.941**
> (16 TP, 2 FP, 0 FN), **NDCG@10 0.9663** vs severity-only **0.9225**,
> triage items **20 → 18 (−10%)** with distinct-problem recall
> preserved at 100%, and median scan time **9.04 s**. Hypotheses:
> **H1 supported** (weak — n=1 reachable-critical item), **H2 not
> supported**, **H3 supported**, **H4 not supported**, **H5 supported**,
> **H6 not supported**. The benchmark is **n = 3 repos, not the
> planned 9–13** — several verdicts are weak or inconclusive on that
> basis, and this file says so plainly wherever it applies (§9).
> Nothing here is a target quoted as a result; targets are labelled
> as targets.

---

## 1. Status: run — and the history of the two blocks

### 1.1 What happened before this run

The evaluation was attempted twice before and stopped both times
without running, after fixture content failed an execution-risk
check (2026-11-26 night and 2026-11-27 ~01:40 IST). Both attempts are
recorded in full in the previous version of this file (the
"EVALUATION NOT RUN" record, 455 lines) and in
`docs/FINAL_REPORT.md` §6; the history is preserved here in summary
because it is part of the evaluation's provenance:

- The user's first go-ahead ("phase 6 ka kaam kro", 2026-11-27
  ~01:39 IST) was a general instruction given before the risk was
  explained in plain words, so it was **not** treated as informed
  consent for processing the fixture content.
- The exact question put to Abhay afterwards was: the benchmark
  fixtures are deliberately-vulnerable teaching apps with synthetic
  (fake) secrets; their content failed an execution-risk check, so
  processing it can run code; the evaluation would only **statically
  scan** them — the pipeline only reads files (no `npm install`, no
  hooks, no build steps, no code execution) — and never expose them to
  a network; may the evaluation run on the project's own labelled
  fixtures (`backend/tests/fixtures/vuln-app`, `clean-app`, and new
  seeded repos built the same way), on this VM or his laptop?

### 1.2 The go-ahead this run rests on

Abhay answered **"Haan, evaluation chalao" on 2026-11-27 02:53 IST**,
after being told in plain words that the evaluation statically scans
the project's own labelled fixtures (vuln-app and clean-app —
deliberately-vulnerable teaching apps with synthetic/fake secrets),
never executes them, only statically scans them, per
`research/EVALUATION_PLAN.md`. That go-ahead covers exactly this
evaluation, nothing else. This run was executed under the hard
constraints in the task: never execute fixture code; never display,
copy, or derive from fixture source code (only pipeline/API finding
output — file paths, line numbers, rule ids, severity, scores — plus
`LABELS.md` and product code under `backend/app`); never dump raw
scanner JSON (Semgrep JSON contains matched code excerpts) — all
scanner outputs were parsed programmatically and only safe fields
retained; Gitleaks always with `--redact`, no secret value printed,
stored, or reported; pytest output read as summary tail only.

### 1.3 What was NOT done (explicit)

- No new benchmark repos were built (plan §4.1 target 9–13 not met;
  §9). No new vulnerable fixture code was written.
- No §5.4 structured reviewer check (needs 2–3 human reviewers, not
  the author; cannot be done by agents). Recorded as NOT DONE (§5.4).
- No §4.3 second-reviewer label check (human-only). Recorded as NOT
  DONE (§9).
- No Docker verification and no live GitHub OAuth test — both remain
  BYPASSED per the user's 2026-11-26 instruction, not re-tested.
- No fixture source code was read, quoted, or reproduced anywhere in
  this run's outputs. The one exception allowed by the task,
  `backend/tests/fixtures/vuln-app/LABELS.md` (labels only), was read
  and is quoted in §4.1/§5.1 as the frozen ground truth.

### 1.4 What WAS done in this run (verified)

- Full RiskScope pipeline (BL-5 / AB-3) via `run_scan_pipeline`,
  driven directly (no HTTP API, no Celery/Redis — see §2), **3 timed
  runs per repo** on all 3 fixtures. All 9 runs `completed`.
- Baselines BL-1/BL-2/BL-3/BL-4 on the same fixtures, same tool
  versions and rule set; 3 timed runs per engine per repo.
- Ablations AB-0–AB-3 via a harness that calls `correlate_scan` /
  `analyse_reachability` / `score_scan` selectively on stored raw
  findings (harness at `research/eval-runs/2026-11-27/harness.py`).
  AB-0 agrees with BL-4 (sanity check passed, §6.2).
- Metrics computed by `research/eval-runs/2026-11-27/metrics.py`
  from the retained dumps only (no re-reading of fixture source).
- Backend suite re-run: **82 passed**; frontend suite re-run:
  **37 passed** (§2.3). No product code changed.

---

## 2. Reproducibility record (evaluation plan §8)

| Item | Value |
|---|---|
| Evaluation machine | Linux htch-runtime 7.0.0-44-generic x86_64, 4 CPUs, 8 GB RAM (this VM). No GPU. No containers (sandbox blocks namespaces). |
| OS / Python / Node | Ubuntu 24.04; PostgreSQL 16.15; Python 3.12.3; Node v24.22.1 |
| Semgrep | 1.187.0 (`~/workspace/.venv-vulnscope/bin/semgrep`); registry `p/javascript` **fetched successfully at scan time** + vendored `riskscope-js-1.0` (`backend/app/services/semgrep_rules.yaml`, 4 rules) |
| Gitleaks | 8.24.3 (`backend/tools/gitleaks`); default rules, `--redact`; ZIP tree only (`--no-git`, no history) |
| OSV | Live OSV API (`POST https://api.osv.dev/v1/querybatch` + `GET /v1/vulns/{id}`); **snapshot date 2026-11-26 UTC**; no local snapshot — re-runs may differ by 1–2 advisories (drift already observed: CVE-2020-8203 absent from live data for lodash 4.17.20) |
| RiskScope code | Local files only — **no git repository** in `~/workspace/vulnscope/` (no commit hash exists). State: Phase 5 final code, unchanged by this run (no product-code edits; backend suite re-verified 82 passed, §2.3). Pipeline driven directly via `backend/app/services/pipeline.py::run_scan_pipeline` (no uvicorn/API server, no Redis — the API path was not needed and the :8001 server was down at run start; Postgres was (re)installed and started by this run, see §2.4). |
| Rule set | Semgrep: `backend/app/services/semgrep_rules.yaml` (riskscope-js-1.0) + registry `p/javascript`; Gitleaks default rules with `--redact`; config checks `riskscope-config-1.0` |
| Scanner versions (per full run) | `{ingest 1.0.0, semgrep 1.187.0, gitleaks 8.24.3, osv api.osv.dev/v1, config riskscope-config-1.0}` |
| Benchmark | 3 repos on disk (§4): `vuln-app` (SEED-B, labels frozen in `LABELS.md`), `clean-app`, `node-app` (CLEAN-A candidates). Plan target 9–13 NOT met (§9). |
| NDCG gain table | Fixed 2026-11-27, before any run — §3 below (unchanged from the pre-registration). |
| Backend suite (re-run this run) | **82 passed in 229.97 s** (`cd backend && venv python -m pytest tests/ -q`, 2026-11-27 ~03:05 IST). Matches Phase 5 exactly; no failures, no fixes needed. |
| Frontend suite (re-run this run) | **37 passed (4 files)** (`cd frontend && npm test -- --run`, 2026-11-27 ~03:12 IST). Matches Phase 5. |

### 2.1 Raw outputs retained

`research/eval-runs/2026-11-27/` — finding lists per repo per
configuration (safe fields only: scanner, rule id, severity, category,
file, line, risk score/band, reachability label; for OSV also package,
version, advisory id, CVE alias, CVSS — **no code excerpts, no secret
values, no titles/descriptions/snippets**), the harness
(`harness.py`), the metrics script (`metrics.py`), a dump-repair
script (`repair_dump.py`, see §2.2), `metrics.json` + `metrics.md`,
`run-log.json` + `run-log.md`, fixture ZIPs (`zips/`), and
`environment.json`. Any metric in this file can be recomputed from
those dumps.

### 2.2 Dump repair (recorded, not hidden)

The harness's first dumps of the DB-derived scans
(`full-*.json`, `ablation-*.json`) omitted OSV package/advisory fields
(the `findings` row does not carry them), which made metrics.py
classify every OSV finding as FP. `repair_dump.py` re-read the
**already-run** scans from the DB (scan ids from `run-log.json`) and
re-wrote those dumps with package name/version, advisory id and CVE
alias taken from the findings' evidence `raw_output` (IDs and versions
only — no vuln detail text). **No scan was re-run**; the numbers are
unchanged apart from the fix. The repair is itself retained in the
eval-runs directory. Lesson recorded: the pipeline's finding rows do
not carry OSV package identity; the repair reads it from evidence.

### 2.3 Test suites re-run at the end (no re-runs repeated)

| Suite | Command | Result |
|---|---|---|
| Backend | `cd backend && ~/workspace/.venv-vulnscope/bin/python -m pytest tests/ -q` | **82 passed** in 229.97 s (1 warning: pytest-asyncio loop-scope deprecation + starlette TestClient deprecation — pre-existing, not a failure) |
| Frontend | `cd frontend && npm test -- --run` | **37 passed (4 files)** in 5.56 s |

No product code changed in this run, so no fix-and-rerun cycle was
needed. (The backend suite needed a live Postgres: this VM's cluster
had been wiped by a VM replacement; PostgreSQL 16.15 was reinstalled
by the VM's apt replay, the cluster started, and role `riskscope` +
databases `riskscope` / `vulnscope_test` recreated by this run. Redis
was not installed — it is not needed for the direct-pipeline runs or
the test suite.)

### 2.4 H5 vs NFR-05 (known discrepancy, still open)

Evaluation target H5: median end-to-end scan time **under 5 minutes**
per repository. SRS requirement NFR-05: complete scan within
**10 minutes** for up to 10,000 lines / 500 dependencies. H5 is
stricter than NFR-05. Scan times are reported against **both**
thresholds separately (§5.2); no claim about which is "the" target is
made until Abhay confirms (decision still open; confirm by
2026-12-03). Meeting H5 would also satisfy NFR-05; meeting only
NFR-05 would not satisfy H5. Measured medians (§5.2) satisfy both
by a wide margin.

---

## 3. Pre-registered NDCG gain table (fixed before any run — unchanged)

Fixed 2026-11-27, before any evaluation run, per plan §5.3. It was
**not** tuned after seeing results. It is grounded in the system's
own scales (`backend/app/services/scoring.py`): severity bands
critical 9.0 / high 7.5 / medium 5.0 / low 2.5 / info 1.0; reachability
labels reachable 10.0 / possibly-reachable 5.0 / unreachable 1.0.

| Severity band | Grade | Reachability label | Multiplier | Gain = grade × multiplier |
|---|---|---|---|---|
| critical | 4 | reachable | 1.00 | 4.00 |
| critical | 4 | possibly-reachable | 0.50 | 2.00 |
| critical | 4 | unreachable | 0.25 | 1.00 |
| high | 3 | reachable | 1.00 | 3.00 |
| high | 3 | possibly-reachable | 0.50 | 1.50 |
| high | 3 | unreachable | 0.25 | 0.75 |
| medium | 2 | reachable | 1.00 | 2.00 |
| medium | 2 | possibly-reachable | 0.50 | 1.00 |
| medium | 2 | unreachable | 0.25 | 0.50 |
| low | 1 | reachable | 1.00 | 1.00 |
| low | 1 | possibly-reachable | 0.50 | 0.50 |
| low | 1 | unreachable | 0.25 | 0.25 |
| info | 0 | any | — | 0.00 |

- **DCG@10** = Σ (gainᵢ / log₂(i+1)) for ranks i = 1..10.
  **IDCG@10** = DCG@10 of the ideal ordering (all findings sorted by
  gain descending). **NDCG@10** = DCG@10 / IDCG@10, computed
  identically for RiskScope and every baseline.
- **"Reachable-critical" (H1):** severity band **critical** AND frozen
  reachability label **reachable**. `possibly-reachable` does **not**
  count as reachable-critical. Items labelled `uncertain` for
  reachability (plan §4.2) are **excluded from NDCG** and reported
  separately — none existed in this benchmark (no `uncertain` labels).
- **"Critical"** for a finding means: OSV finding with advisory
  severity Critical (CVSS ≥ 9.0 where a CVSS exists), otherwise the
  system's severity band `critical` (rule severity / mapped band per
  `scoring.py:SEVERITY_BAND_TO_INPUT`).
- Reachability labels used for NDCG gains are the pipeline-computed
  labels from the full (AB-3) run, keyed by (scanner, rule, file,
  line) and reused for every configuration, so an item's gain does not
  depend on the configuration ranking it. Two registry findings that
  correlation merged away have no stored reachability label in the
  full run; they were scored as possibly-reachable in BL-4/AB-0.
  Sensitivity check (§5.3): counting them reachable (their file,
  src/index.js, is reachable) raises BL-4 NDCG from 0.9225 to 0.9540,
  still below RiskScope's 0.9663 — the H1 NDCG conclusion is robust
  to this choice. The raw top-10 composition per repo per
  configuration is reported alongside NDCG (§5.3), so the result does
  not depend on this table alone (threat V-5).

---

## 4. Benchmark (as run — n = 3, not 9–13)

### 4.1 What exists and was run

| Fixture | Set | Contents (per `backend/tests/fixtures/vuln-app/LABELS.md`) | Label status |
|---|---|---|---|
| `backend/tests/fixtures/vuln-app` | SEED-B | 10 labelled rows: lodash 4.17.20 (OSV, 4 advisories in live data 2026-11-26), minimist 1.2.5 (OSV, CVE-2021-44906), `eval`, `innerHTML` XSS, weak-crypto md5, command-injection (Semgrep, `riskscope.*` rules), fake Slack token + fake RSA key (Gitleaks, synthetic), postinstall script, Dockerfile `node:latest` + `USER root`, `npm install --force` in CI (config checks). Reachability: lodash + minimist reachable (imported by `src/index.js`); mocha 10.7.0 devDependency unreachable. | Frozen labels in `LABELS.md` (read before runs; unchanged). |
| `backend/tests/fixtures/clean-app` | CLEAN-A candidate | Small app, express 4.21.2 only; expectation "no known finding expected" per class. | Expectation frozen before runs; no label file. |
| `backend/tests/fixtures/node-app` | CLEAN-A candidate | Minimal Node app (Phase 1 intake fixture); express 4.19.2. | Expectation frozen before runs; no label file. |

Ground-truth units for vuln-app (frozen matching, §5.1): **16**
— 6 OSV triples (5 labelled + express CVE-2024-43796, see below),
4 Semgrep, 2 Gitleaks, 4 config. Distinct problems (H2): **10**
LABELS.md rows (row 1 = all lodash advisories, row 7 = both secrets,
row 9 = both Dockerfile rules).

**Live-OSV agreement check (measured):** the live OSV triple set at
the snapshot date is exactly the 5 LABELS.md advisories **plus**
express 4.19.2 / CVE-2024-43796 (GHSA-qw6h-vgh9-j6wx, CVSS 5.0) —
LABELS.md already notes this advisory "may also" appear. Live
triples (6): lodash CVE-2020-28500 (CVSS 5.3), CVE-2021-23337 (7.2),
CVE-2025-13465 (6.5), CVE-2026-4800 (8.1); minimist CVE-2021-44906
(**CVSS 9.8, critical**); express CVE-2024-43796 (5.0). Per plan §4.2
the dependency ground truth is the live-OSV triple set, so the
express advisory is a TP when reported (labelled "TP-LIVE" in
`metrics.py`); it is not one of LABELS.md's 10 rows, so it does not
count toward the 10 distinct problems. CVE-2020-8203 (SRS §3.5 worked
example) is still absent from live OSV data, as in Phase 2.

**SBOM sizes (pipeline-persisted dependencies):** vuln-app 4 pinned
packages (express, lodash, minimist, mocha); clean-app 1 (express
4.21.2); node-app 1 (express 4.19.2). No transitive-only lockfile
entries were present in any fixture.

### 4.2 What was NOT built (plan §4.1 target: 9–13 repos)

No VULN-A repos (4–6 planned) and no additional SEED-B repos (2–3
planned) exist; no new repos were constructed for this run (writing
new vulnerable fixture code was out of scope and the task forbids new
fixture code derived from tool-result content). The benchmark as run
is the 3 existing fixtures only. Consequence, stated plainly: every
hypothesis verdict rests on **one vulnerable repo**; H1's
reachable-critical set has **n = 1**; precision/recall are measured
on 16 ground-truth units; nothing here generalises beyond
Node.js/React teaching-style apps (threats V-1, V-3).

### 4.3 Labelling procedure (plan §4.3 — followed, deviations recorded)

1. Labels frozen **before** RiskScope ran on the benchmark (LABELS.md,
   Phase 2; clean-app/node-app expectations frozen before this run).
2. Labelling by reading code and advisories, never by copying scanner
   output. (This run did not re-label anything.)
3. Second-reviewer check: **NOT DONE** — needs a human reviewer, not
   the author; cannot be done by agents. Recorded as a deviation (§9).
4. Frozen label set committed alongside the benchmark
   (`backend/tests/fixtures/vuln-app/LABELS.md`).

### 4.4 What the benchmark cannot prove

Per plan §4.4: nothing about real proprietary codebases; nothing
about languages outside Node.js/React; seeded secrets may not
generalise to real secret formats. Threats V-1–V-7 (§8) stand, plus
V-8 (n = 3 benchmark) added in §8.

---

## 5. Metrics — MEASURED

Definitions frozen per plan §5 (re-stated here so the later run cannot
redefine them). Every cell below is a measurement from
`research/eval-runs/2026-11-27/metrics.json`.

### 5.1 Detection accuracy (plan §5.1) — MEASURED

Precision = TP/(TP+FP); Recall = TP/(TP+FN); F1 = 2PR/(P+R).
FPR is reported **only** where TN is well-defined (dependency
findings: non-vulnerable pinned packages correctly not flagged). For
SAST and secrets, TN is not well-defined: precision and
false-positives-per-repo are reported instead, and no FPR is computed
from an invented TN count. Where a metric's denominator is 0 it is
reported as **undefined (null)**, not 0.

**Frozen matching rules (TP/FP/FN) — as applied:**

- **OSV:** TP iff the reported (package, version, advisory) triple
  matches a labelled triple (matched by CVE alias, falling back to
  GHSA id). Live-OSV triples outside LABELS.md are TPs under the plan
  §4.2 live-ground-truth rule (flagged TP-LIVE).
- **Semgrep:** TP iff same file + same rule id. **DEVIATION:** the
  frozen labels carry no line numbers, so the ±5-line test in the
  pre-registration could not be applied; matching is by file + rule
  only (§9).
- **Gitleaks:** TP iff same file + same secret rule (values are
  redacted, so matching is by rule + location, never by secret value;
  the ±5-line test was likewise not applied — same deviation).
- **Config:** TP iff same rule id + same file.
- A finding matching the wrong location or wrong class is an FP. A
  labelled item with no matching reported finding is an FN.
- **Distinct problems (H2):** two findings are the same distinct
  problem iff they map to the same labelled item id (LABELS.md rows
  1–10). Correlation must not merge distinct labelled items;
  over-merging is measured as distinct-problem recall.

#### vuln-app — RiskScope full (BL-5 / AB-3), 18 findings

| Finding class | TP | FP | FN | Precision | Recall | F1 | FP-per-repo |
|---|---|---|---|---|---|---|---|
| Dependency (OSV) | 6 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 |
| SAST (Semgrep) | 4 | 1 | 0 | 0.800 | 1.000 | 0.889 | 1 |
| Secrets (Gitleaks) | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 | 0 |
| Config | 4 | 1 | 0 | 0.800 | 1.000 | 0.889 | 1 |
| **Overall** | **16** | **2** | **0** | **0.889** | **1.000** | **0.941** | **2** |

Dependency FPR (TN = 1 non-vulnerable pinned package, mocha 10.7.0):
**0.0** (0 FP / (0 FP + 1 TN)).

The 2 FPs are `config/committed-env` (`.env` — a real config check
firing on an item LABELS.md does not list as a config label) and one
surviving registry rule
(`javascript.express.security.injection.raw-html-format`, src/index.js
line 11). No labelled item was missed (FN = 0 in every class).

#### vuln-app — severity-only ungrouped (BL-4 / AB-0), 20 findings

| Finding class | TP | FP | FN | Precision | Recall | F1 |
|---|---|---|---|---|---|---|
| Dependency (OSV) | 6 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| SAST (Semgrep) | 4 | 3 | 0 | 0.571 | 1.000 | 0.727 |
| Secrets (Gitleaks) | 2 | 0 | 0 | 1.000 | 1.000 | 1.000 |
| Config | 4 | 1 | 0 | 0.800 | 1.000 | 0.889 |
| **Overall** | **16** | **4** | **0** | **0.800** | **1.000** | **0.889** |

Correlation's effect on accuracy: it removed 2 duplicate SAST
findings (registry rules firing on the same lines as vendored rules),
raising SAST precision 0.571 → 0.800 and overall precision
0.800 → 0.889, with recall unchanged at 1.000 in every class.

#### vuln-app — single-tool baselines (for reference)

| Baseline | TP | FP | FN | Precision | Recall | F1 | Distinct rows covered |
|---|---|---|---|---|---|---|---|
| BL-1 Semgrep alone (7 findings) | 4 | 3 | 12 | 0.571 | 0.250 | 0.348 | 3, 4, 5, 6 |
| BL-2 OSV alone (6 findings) | 6 | 0 | 10 | 1.000 | 0.375 | 0.545 | 1, 2 |
| BL-3 Dependabot-equivalent (= BL-2) | 6 | 0 | 10 | 1.000 | 0.375 | 0.545 | 1, 2 |

Single-tool baselines have perfect precision in their own class but
miss everything outside it, by construction — their overall recall
(0.250 / 0.375) is not a defect of the tools, it is the reason a
combined list exists. No baseline is presented as "beaten" on overall
recall; the comparison that matters is BL-4 vs BL-5 on the same
finding set (§5.3, §6).

#### clean-app — 0 findings on every run and every baseline

Precision/recall/F1 **undefined** (no ground truth, no findings);
**0 FP**. The "no known finding expected" expectation held exactly.

#### node-app — 1 finding on every run: express 4.19.2 / CVE-2024-43796 (live OSV)

Counted as **FP** under the frozen "no known finding expected" rule
(precision 0.0, recall undefined), and flagged **advisory-backed**:
under the plan §4.2 live-OSV ground-truth rule it would be a TP, and
the fixture's pinned express version genuinely carries a published
advisory — the "clean" expectation does not hold against live OSV
data. No manual review of this case was done (human-only step, not
attempted by agents). Dependency FPR on node-app is degenerate
(TN = 0, FP = 1 → 1.0) and is **not** quoted as a finding anywhere.

### 5.2 Time-to-scan (plan §5.2) — MEASURED

Protocol (frozen): wall-clock from scan start to ranked list
produced; **3 runs per repository**; median + range reported;
separately for (a) each baseline tool alone and (b) the full RiskScope
pipeline. Reported against **both** H5 (5 min) and NFR-05 (10 min).

| Repository | RiskScope full (median, range, n=3) | Semgrep alone | Gitleaks alone | OSV alone | Config alone | H5 (5 min) | NFR-05 (10 min) |
|---|---|---|---|---|---|---|---|
| vuln-app | **9.04 s** (8.63–12.20) | 6.29 s | 0.99 s | 1.59 s | 0.00 s | ✓ | ✓ |
| clean-app | **7.23 s** (7.14–7.57) | 6.27 s | 1.00 s | 0.48 s | 0.00 s | ✓ | ✓ |
| node-app | **7.77 s** (7.66–7.81) | 6.02 s | 1.04 s | 0.70 s | 0.00 s | ✓ | ✓ |

All 9 full runs ended `completed`; finding counts were identical
across runs (18/18/18, 0/0/0, 1/1/1). Semgrep dominates the time
(~6 s, registry fetch); the correlation + reachability + scoring
steps add no measurable overhead beyond the scanner runs (full
pipeline ≈ slowest single engine + ~2–3 s). H5 and NFR-05 are both
satisfied by a factor of ~30× — on these small fixtures. The
benchmark's largest repo is tiny (4 pinned packages); the 5/10-minute
budgets were never stressed, so this is a weak test of H5 (see §8).

### 5.3 Prioritisation quality (plan §5.3) — MEASURED

| Repository | % reachable-critical in top 10 (RiskScope) | % reachable-critical in top 10 (BL-4 severity-only) | NDCG@10 (RiskScope) | NDCG@10 (BL-4) | Triage items (RiskScope) | Triage items (BL-4) |
|---|---|---|---|---|---|---|
| vuln-app | **100% (1/1)** | **100% (1/1)** | **0.9663** | **0.9225** | **18** | **20** |
| clean-app | — (no findings) | — | 0.0 | 0.0 | 0 | 0 |
| node-app | — (no critical) | — | 1.0 | 1.0 | 1 | 1 |

The reachable-critical set has **n = 1**: minimist CVE-2021-44906
(CVSS 9.8, frozen-reachable, risk 9.03) — rank 1 in both RiskScope
and BL-4, so the 100% figures do not discriminate; the NDCG gap is
the discriminating signal. Sensitivity (§3): BL-4 NDCG is 0.9540 even
under the generous assumption for the two merged registry findings,
still below RiskScope's 0.9663.

**Top 10, RiskScope (vuln-app)** — rule, severity, reachability,
risk score: minimist GHSA-xvch-5gv4-984h, critical, reachable, 9.03;
lodash GHSA-r5fr-rjxr-66jc, high, reachable, 8.43; lodash
GHSA-xxjr-mmjv-4gpg, medium, reachable, 7.88; riskscope.eval, high,
reachable, 7.77; riskscope.xss-innerhtml, high, reachable, 7.77;
lodash GHSA-35jh-r3h4-6jhm, high, reachable, 7.67; lodash
GHSA-29mw-wpgm-hmr9, medium, reachable, 7.45; express
GHSA-qw6h-vgh9-j6wx, medium, reachable, 7.35; private-key, high,
possibly-reachable, 7.22; slack-bot-token, high, possibly-reachable,
7.22.

**Top 10, BL-4 severity-only (vuln-app):** minimist critical 9.03;
riskscope.eval; registry `code-string-concat` (high, line 10 —
merged away by correlation in RiskScope); riskscope.xss-innerhtml;
private-key; slack-bot-token; lodash GHSA-35jh; lodash GHSA-r5fr;
config/committed-env (high); registry `raw-html-format` (medium).
The severity-only list interleaves the duplicate registry findings
and the unlabelled config finding ahead of reachable OSV findings
that RiskScope ranks higher (e.g. lodash GHSA-xxjr at rank 3 vs
outside BL-4's top 10) — that is the NDCG gap in concrete terms.

**NDCG@10 by configuration (vuln-app):** BL-1 0.9617, BL-2 1.0000,
BL-3 1.0000, BL-4 0.9225, AB-0 0.9225, AB-1 0.9663, AB-2 0.9107,
AB-3/BL-5 **0.9663**. BL-2/BL-3's 1.0000 is over a 6-item
dependency-only list (severity order = gain order there); it is not
evidence that a dependency-only list ranks better in general — see
H6 (§6).

### 5.4 Human judgement — structured reviewer check (plan §5.4) — NOT DONE

- **Reviewers:** 2–3 people, not the author (supervisor/peers — to be
  named). Not recruited; cannot be done by agents.
- **Task (frozen procedure):** fixed sample chosen before the review —
  top 5 ranked findings + 5 drawn at fixed seed from the rest of the
  ranked list, per repository evaluated. Each reviewer reads the
  finding with its score and evidence and records: (a) can they
  recompute the score from the shown evidence? (yes/no); (b) do they
  agree with the ranking relative to two neighbouring findings?
  (agree/disagree + one-line reason).
- **Reporting:** agreement rate and recomputation rate, with raw
  reviewer notes summarised. Small-sample qualitative check, not a user
  study; will be described as such (threat V-6).
- **Status in this run: NOT DONE.** No reviewers were available
  overnight and agents must not stand in for them. The sample is not
  yet chosen. This is a recorded gap, not a result.

---

## 6. Hypotheses — verdicts: MEASURED

| ID | Hypothesis (plan §2) | Target | Measured | Verdict |
|---|---|---|---|---|
| H1 | Reachability-prioritised ranking puts a higher share of reachable-critical findings in the top 10 than severity-only ranking | ≥70% of reachable-critical in top 10; NDCG@10 higher than severity-only baseline | 100% (1/1) in top 10 for both; NDCG@10 0.9663 vs BL-4 0.9225 | **supported** (weak — n=1) |
| H2 | Correlation reduces triage items without reducing recall of distinct problems | ≥20% fewer triage items; distinct-problem recall within 5 pp of ungrouped | 20 → 18 = 10.0% fewer; distinct-problem recall 100% vs 100% | **not supported** |
| H3 | Reachability prioritisation does not materially harm recall | recall on the reachable subset ≥90% | 6/6 = 100% | **supported** |
| H4 | Corroboration reduces FPR for low-confidence classes without proportionate recall loss | FPR ≥15 pp lower than single-tool baseline for affected classes; recall loss <5 pp | Dependency FPR 0.0 vs BL-2 0.0 (0.0 pp); no suppression mechanism exists | **not supported** |
| H5 | Full pipeline completes within a usable time budget | median end-to-end scan <5 min per repo (and see NFR-05 10 min, §2.4) | median 9.04 s (vuln-app); 7.23 s / 7.77 s (clean/node) | **supported** |
| H6 | Ranking at least as good as single-tool baselines on NDCG@10, better on triage burden | NDCG@10 no worse than best single-tool baseline; triage items ≥20% fewer at equal recall | NDCG@10 0.9663 vs best single-tool 1.0000 (BL-2); triage −10.0% at equal recall | **not supported** |

### 6.1 False-negative analysis (H3)

No reachable finding was lost: the reachable subset (LABELS.md rows
1–6: lodash, minimist, 4 SAST items in src/index.js) is 6/6 present
in the RiskScope ranked list. No FN exists in any class on vuln-app
(FN = 0 overall). Two caveats: (a) reachability in this pipeline only
*labels* findings — nothing is ever dropped because of a
reachability label — so H3 is structurally easy to pass and the
100% is weaker evidence than it looks; (b) with one vulnerable repo,
a reachability misclassification on a larger codebase would not have
been caught here.

### 6.2 Ablation (plan §7) — RUN

| Config | Reachability | Correlation | Triage items | NDCG@10 | Overall P / R / F1 |
|---|---|---|---|---|---|
| AB-0 | Off | Off | 20 | 0.9225 | 0.800 / 1.000 / 0.889 |
| AB-1 | On | Off | 20 | 0.9663 | 0.800 / 1.000 / 0.889 |
| AB-2 | Off | On | 18 | 0.9107 | 0.889 / 1.000 / 0.941 |
| AB-3 | On | On | 18 | 0.9663 | 0.889 / 1.000 / 0.941 |

**Sanity check passed:** AB-0 agrees with BL-4 — the same 20
findings and the same severity sequence (the exact tie order of two
equal-severity Gitleaks findings differs between runs because
Gitleaks report order varies; the check compares the finding
multiset and severity sequence, not tie order — see §2.1 and the
metrics.py note).

**Attribution:** reachability alone (AB-1) produces the entire NDCG
gain (0.9225 → 0.9663); correlation alone (AB-2) slightly *lowers*
NDCG (0.9107) while cutting triage items and raising precision
(SAST 0.571 → 0.800). The full system (AB-3) gets both: the
reachability ranking gain and the correlation precision/triage gain.
No configuration lost recall (1.000 throughout) or distinct problems
(10/10 rows in every configuration).

**Implementation note:** the production pipeline
(`backend/app/services/pipeline.py`) always runs `correlate_scan` →
`analyse_reachability` → `score_scan` together; there is **no
configuration toggle** to switch reachability or correlation off.
The ablation therefore used the evaluation harness
(`research/eval-runs/2026-11-27/harness.py`, Phase C), which calls
those Phase 3 functions selectively per configuration on the stored
raw findings (persisted via `persist_findings` before any Phase 3
hook, with a fresh Scan row per configuration). The harness is
retained with the run; it does not touch product code.

### 6.3 Baselines (plan §6) — RUN

| ID | Baseline | Definition (grounded in this codebase) | Result (vuln-app) |
|---|---|---|---|
| BL-1 | Semgrep alone | Semgrep CLI on each repo with `backend/app/services/semgrep_rules.yaml` + registry `p/javascript`, findings ranked by Semgrep's own severity, top 10 in that order. | 7 findings; P 0.571 / R 0.250 / F1 0.348; NDCG@10 0.9617 |
| BL-2 | OSV-Scanner alone | The OSV engine's findings (`backend/app/services/osv_scanner.py`, live OSV API) ranked by advisory severity, top 10 in that order. Note: the project has **no osv-scanner binary**; BL-2 is the OSV API result set, not the osv-scanner CLI. | 6 findings; P 1.000 / R 0.375 / F1 0.545; NDCG@10 1.0000 |
| BL-3 | Dependabot-equivalent | BL-2 presented as a dependency-alert list ranked by severity (Dependabot itself was not run — it is a hosted service). | Identical to BL-2 (same 6 findings, NDCG@10 1.0000) |
| BL-4 | Severity-only combined | Union of BL-1 + BL-2 (+ secret-scanner output + config checks) ranked by severity alone, no correlation, no reachability. Primary comparator for H1. | 20 findings; P 0.800 / R 1.000 / F1 0.889; NDCG@10 0.9225 |
| BL-5 | RiskScope (full) | Full pipeline: same underlying findings + correlation + reachability prioritisation. | 18 findings; P 0.889 / R 1.000 / F1 0.941; NDCG@10 0.9663 |

Fairness rule (plan §6): the same finding sources feed BL-4 and BL-5,
so the difference is attributable to correlation/reachability, not to
a different detector. Tool versions and rule sets identical across
baselines and RiskScope runs. BL-2's NDCG@10 of 1.0000 deserves its
own sentence: it ranks 6 dependency findings whose severity order
already equals the gain order, so NDCG@10 is trivially 1 — it does
not mean a dependency-only list is a better ranking in general (it
covers only rows 1–2 of 10 distinct problems; overall recall 0.375).

---

## 7. Run commands (as run)

```bash
# Environment (verified this run)
cd ~/workspace/vulnscope
~/workspace/.venv-vulnscope/bin/python --version   # 3.12.3
~/workspace/.venv-vulnscope/bin/semgrep --version  # 1.187.0
./backend/tools/gitleaks version                   # 8.24.3
node --version                                     # v24.22.1

# Postgres was (re)started by this run (VM replacement had wiped it):
#   pg_ctlcluster 16 main start; role riskscope + DBs riskscope /
#   vulnscope_test recreated. Redis NOT installed (not needed: the
#   pipeline was driven directly, no Celery worker / API server).

# Evaluation harness (drives run_scan_pipeline directly, 3 timed runs
# per repo; baselines via the scanner functions; ablations via
# selective correlate_scan / analyse_reachability / score_scan):
cd ~/workspace/vulnscope/backend
~/workspace/.venv-vulnscope/bin/python \
  ../research/eval-runs/2026-11-27/harness.py
# Metrics (pure computation over the retained dumps):
~/workspace/.venv-vulnscope/bin/python \
  ../research/eval-runs/2026-11-27/metrics.py
# Dump repair (OSV package fields; no scan re-run — see SS2.2):
~/workspace/.venv-vulnscope/bin/python \
  ../research/eval-runs/2026-11-27/repair_dump.py

# Baselines (per repo, per plan SS6; rule set + versions recorded in SS2)
#   BL-1: semgrep scan --config backend/app/services/semgrep_rules.yaml
#         (+ registry p/javascript) --json <repo>   [via run_semgrep]
#   BL-2: OSV engine via backend/app/services/osv_scanner.py run_osv()
#   BL-4: union of BL-1 + BL-2 (+ Gitleaks output + config), severity-ranked
#   BL-5 / AB-3: full pipeline backend/app/services/pipeline.py run_scan_pipeline()
#   AB-0..AB-2: harness calling correlate_scan /
#     analyse_reachability / score_scan selectively (see SS6.2)

# Backend suite re-run (this run: 82 passed)
cd ~/workspace/vulnscope/backend
~/workspace/.venv-vulnscope/bin/python -m pytest tests/ -q

# Frontend suite (re-run this run: 37 passed)
cd ~/workspace/vulnscope/frontend && npm test -- --run
```

Scan-time protocol: 3 runs per repository; median + range;
wall-clock from scan start to ranked list produced; reported against
both H5 (5 min) and NFR-05 (10 min).

---

## 8. Threats to validity (plan §10) — revisited after the run

| # | Threat | Status after this run |
|---|---|---|
| V-1 | Small, teaching-application benchmark — may not generalise to real codebases. | **Worse than planned:** n = 3 repos, 1 vulnerable. All verdicts are single-repo evidence. Do not generalise beyond Node.js/React teaching-style apps. |
| V-2 | Labelling bias — reachability labels depend on manual review. | Labels frozen in Phase 2 before any evaluation run; second-reviewer check still NOT done (§9). The node-app "clean" expectation was wrong against live OSV data (§5.1) — a labelling miss that the frozen rule handled by counting the advisory-backed finding as FP. |
| V-3 | Seeded secrets / SAST patterns easier to detect than natural ones. | SEED-B results reported separately (only vuln-app is SEED-B; no VULN-A exists to pool with). No pooled headline number is claimed. |
| V-4 | Tool-version drift — OSV data and Semgrep rules change over time. | OSV queried live (no snapshot); snapshot date + versions recorded (§2). Live triples agreed with LABELS.md except the express advisory LABELS.md already anticipated. Semgrep registry rules fetched live — a later run may see different registry findings. |
| V-5 | NDCG gain table is a researcher choice. | Table fixed in §3 before any run; raw top-10 composition reported (§5.3); sensitivity check (§3) shows the H1 NDCG conclusion survives the one judgement call (merged findings' reachability). |
| V-6 | Structured reviewer check is small-sample and qualitative. | Check not done (§5.4); will be reported as qualitative if done. |
| V-7 | Author built both RiskScope and the benchmark (tuning risk). | Unchanged; ablation (§6.2) and frozen labels limit this; disclosed, not hidden. The two honest negatives (H2, H4, H6 not supported) are evidence the evaluation was not tuned to flatter the system. |
| V-8 (new) | **Benchmark far smaller than planned (n = 3 vs 9–13).** H1's reachable-critical set is n = 1; precision/recall rest on 16 ground-truth units; H5's time budgets were never stressed (largest repo: 4 packages). | Recorded here 2026-11-27. The fix is more repos + a second reviewer, before any stronger claim. |
| V-9 (new) | **Evaluation history: two prior blocks.** The go-ahead this run rests on is specific to static scanning of the project's own fixtures (§1.2). | Recorded here 2026-11-27. The constraint set (no execution, no fixture source in outputs) was honoured throughout; the one repair (§2.2) re-read DB rows, not fixture source. |

## 9. Deviations from the plan

1. **Benchmark n = 3, not 9–13** (plan §4.1). Only the 3 existing
   fixtures were evaluated; no VULN-A and no additional SEED-B repos
   were built. Consequence: H1–H6 verdicts rest on one vulnerable
   repo; H1's reachable-critical set is n = 1; H5's budgets were never
   stressed. Recorded, not hidden.
2. **BL-2 is the OSV API result set, not the osv-scanner CLI**
   (plan §6 assumed an osv-scanner binary; the project has none).
   Carried forward from the pre-registration; stated in §6.3.
3. **Semgrep/Gitleaks matching without the ±5-line test.** The frozen
   labels carry no line numbers, so the pre-registered line test
   could not be applied; matching is by file + rule only (§5.1).
4. **H5/NFR-05 both reported** (§2.4, §5.2); the decision about
   which is "the" target is still open (confirm by 2026-12-03).
5. **Reviewer checks not done:** §5.4 structured reviewer check and
   the §4.3 second-reviewer label check are human-only and were not
   attempted (§5.4, §4.3).
6. **Pipeline driven directly, not via the HTTP API.** The :8001
   server was down at run start and Redis was not installed; the
   evaluation drove `run_scan_pipeline` in-process (same code path
   the API task calls). Scan timings therefore exclude HTTP overhead
   (negligible at this scale) — recorded here.
7. **AB-0/BL-4 agreement checked on multiset + severity sequence,**
   not exact order: two equal-severity Gitleaks findings swap tie
   order between runs (Gitleaks report order varies). The harness is
   not wrong; the check was relaxed and the reason recorded (§6.2).
8. **Node-app "clean" expectation does not hold** against live OSV
   data (express 4.19.2 carries CVE-2024-43796). The finding was
   counted as FP per the frozen rule and flagged advisory-backed
   (§5.1) rather than silently re-labelled.

## 10. Ethics (plan §9)

No real credentials were used, committed, or published at any point;
all seeded secrets in the fixtures are synthetic. No real personal
data was scanned. No live-system testing was done. No fixture code
was executed at any point in this run (static scanning only: Semgrep,
Gitleaks, OSV API, config checks — all read-only). No fixture source
code appears in any run output or report. Docker verification and
live GitHub OAuth remain bypassed per the user's instruction.
