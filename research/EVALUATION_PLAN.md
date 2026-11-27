# RiskScope — Evaluation Plan

| Field | Value |
|---|---|
| Project | RiskScope — B.Tech Final-Year Cybersecurity Project |
| Author | Abhay Kumar |
| Phase | Phase 0 — Documentation only |
| Status | Plan only. **No experiment has been run and no result exists yet.** |
| Related documents | [SRS](../docs/SRS.md) · [Architecture](../docs/ARCHITECTURE.md) · [Threat Model](../docs/THREAT_MODEL.md) · [Research Gap](RESEARCH_GAP.md) |
| Date | 26 November 2026 |

> **Explicit statement — read first.**
> This document is a plan for an evaluation that has **not yet been
> conducted**. There are **no results** in this document. Every number in
> it is a **target, a threshold, or a hypothesis** — never a claimed
> measurement. When the evaluation is run in a later phase, its results
> will be recorded in `research/RESULTS.md`, and only there. Nothing in
> this plan should be quoted as a finding about RiskScope, Semgrep,
> OSV-Scanner, Dependabot, or any other tool.

---

## 1. Evaluation Goals

The evaluation answers the research question in
[Research Gap](RESEARCH_GAP.md) §5.1: does RiskScope's correlation +
reachability prioritisation produce a more actionable ranked finding list
than the underlying scanners run separately and ranked by severity alone?

It must answer that question in a way that is:

1. **Measurable** — precision, recall, false-positive rate, ranking
   quality, and scan time, each defined in §5.
2. **Comparative** — against named baselines (§6), not against an
   unstated impression.
3. **Attributable** — ablation (§7) shows which component (reachability,
   correlation) causes any observed change.
4. **Reproducible** — same benchmark, same tool versions, same commands,
   recorded in §8.
5. **Honest about limits** — threats to validity (§10) and ethics (§9)
   are stated before the experiment, not after.

## 2. Hypotheses

Each hypothesis is numbered, falsifiable, and tied to a metric in §5.
"H" hypotheses are the project's claims; a failed hypothesis is a valid
outcome and will be reported as such.

| ID | Hypothesis | Metric(s) | Target (threshold for "supported") |
|---|---|---|---|
| H1 | RiskScope's correlated, reachability-prioritised ranking places a higher share of reachable-critical findings in the top 10 than severity-only ranking of the same findings. | % of reachable-critical findings in top 10; NDCG-style ranking check (§5.3) | Target: at least 70% of reachable-critical findings appear in the top 10, and NDCG@10 is higher than the severity-only baseline. *Target, not a result.* |
| H2 | Correlation (grouping findings that share a file, dependency, or data flow) reduces the number of items a developer must triage, without reducing recall of distinct underlying problems. | Triage item count; recall of distinct problems (§5.1) | Target: at least 20% fewer triage items than the ungrouped list, with recall of distinct problems within 5 percentage points of the ungrouped list. *Target, not a result.* |
| H3 | Reachability prioritisation does not materially harm recall: reachable findings are not lost because the reachability check misclassifies them as unreachable. | Recall on reachable findings; false-negative analysis (§5.1) | Target: recall on the reachable subset is at least 90%. *Target, not a result.* |
| H4 | Corroboration reduces the false-positive rate for low-confidence finding classes (notably secrets and low-confidence SAST rules) without a proportionate loss of recall. | False-positive rate; precision and recall per finding class (§5.1) | Target: false-positive rate at least 15 percentage points lower than the single-tool baseline for the affected classes, with recall loss under 5 percentage points. *Target, not a result.* |
| H5 | RiskScope's full pipeline (scan + correlation + reachability) completes within a usable time budget on the benchmark's largest repository. | Time-to-scan (§5.2) | Target: median end-to-end scan time under 5 minutes per repository on the evaluation machine (spec recorded in §8). This is stricter than the SRS performance requirement NFR-05 (complete scan within 10 minutes for up to 10,000 lines / 500 dependencies); meeting H5 therefore also satisfies NFR-05, but H5 is an evaluation target, not a claim that NFR-05 has been met. *Target, not a result.* |
| H6 | RiskScope's ranking is at least as good as the single-tool baselines on ranking quality (NDCG@10), and better on triage burden (fewer items for the same recall). | NDCG@10; triage item count (§5) | Target: NDCG@10 no worse than the best single-tool baseline, and triage items at least 20% fewer at equal recall. *Target, not a result.* |

**Null hypotheses.** For H1–H4, the null is that the component makes no
difference (or makes it worse). The evaluation will report the measured
difference and whether it meets the target; it will not claim support for
a hypothesis that misses its target.

## 3. Scope

- **Languages / frameworks:** Node.js and React (JavaScript/TypeScript)
  applications only — matching the research gap's scope.
- **Finding classes:** (a) dependency vulnerabilities (known CVEs /
  advisories via OSV data), (b) static-analysis findings (SAST rules),
  (c) secrets.
- **What is evaluated:** the *ranking and grouping* of findings, and the
  *accuracy* of the underlying detection as it affects that ranking.
  RiskScope is not evaluated as a replacement scanner engine; its
  detection components are the named baseline tools themselves (§6).
- **Out of scope:** other languages, container/image scanning, dynamic
  (DAST) testing, fix generation quality, and the web UI's usability
  (except the structured reviewer check in §5.4, which assesses whether
  the ranked list is understandable, not whether the UI is polished).

## 4. Datasets — Benchmark Construction Plan

No benchmark exists yet. It will be constructed in the evaluation phase
as follows. The construction plan is part of the method and must be
followed (and any deviation recorded) so the benchmark is labelled
*before* RiskScope is run on it — labelling after seeing RiskScope's
output would bias the results.

### 4.1 Benchmark composition (planned)

| Set | Planned size | Contents | Labelling |
|---|---|---|---|
| VULN-A | 4–6 repos | Vulnerable Node/React sample applications, of the Damn Vulnerable NodeJS Application (DVNA) / OWASP Juice Shop *style* — i.e. deliberately vulnerable teaching applications. Final selection to be recorded in RESULTS.md; the named examples are candidates, not a promise that each will be included. | Each known vulnerability is labelled with: location, class, severity (from its advisory where one exists), and whether it is reachable from an application entry point (labelled by manual review, §4.3). |
| CLEAN-A | 3–4 repos | Clean Node/React sample applications with no known seeded vulnerability — small real-world-style starter/boilerplate projects or tutorial applications, selected and recorded at construction time. | Labelled "no known finding expected" for each finding class; any finding on these repos is a candidate false positive, subject to manual review (§4.3). |
| SEED-B | 2–3 repos | Repositories constructed for this project by taking a clean base and seeding: (a) known-vulnerable dependency versions (pinned to versions with published OSV advisories), (b) seeded secrets (synthetic values in the format of real secrets, e.g. a fake AWS-style key — never a real credential), and (c) a small number of seeded SAST patterns. | Every seeded item is labelled with its exact location and expected finding; the seed list is the ground truth for recall on this set. |
| **Total** | **9–13 repos** | | |

*Sizes are a plan, not a result.* If a candidate repository cannot be
used (licence, size, or it will not build/parse), it will be replaced and
the replacement recorded in RESULTS.md.

### 4.2 Ground-truth labelling

1. **Dependency findings:** ground truth is the set of (package,
   version, advisory) triples that OSV data associates with the pinned
   versions in each repo at the time of the evaluation. The OSV data
   snapshot date and version will be recorded.
2. **SAST findings:** ground truth is the set of seeded patterns
   (SEED-B) plus the documented vulnerabilities of the teaching
   applications (VULN-A), each confirmed by manual review of the code.
   A SAST finding counts as a true positive only if it matches a
   labelled location *and* class; a match at the wrong location or of
   the wrong class is a false positive.
3. **Secrets:** ground truth is the seeded secret list (SEED-B) plus any
   secrets documented in the teaching applications. A finding counts as
   a true positive only if it identifies a seeded/documented secret.
4. **Reachability:** each labelled dependency finding is marked
   *reachable* or *unreachable* by manual review of the call/import
   graph from application entry points. Where the reviewer is unsure,
   the item is marked *uncertain* and reported separately — it is not
   silently counted as either.

### 4.3 Labelling procedure (to avoid bias)

1. The benchmark and its labels are constructed and frozen **before**
   RiskScope is run on it.
2. Labelling is done by reading code and advisories, not by running
   RiskScope (or any baseline) and copying its output.
3. At least one labelled item per finding class is independently
   re-checked by a second reviewer (the project supervisor or a peer,
   to be named in RESULTS.md). Disagreements are recorded, not resolved
   silently.
4. The frozen label set, including the *uncertain* reachability marks,
   is committed alongside the benchmark (location to be recorded in
   RESULTS.md).

### 4.4 What the benchmark cannot prove

- It cannot prove performance on real proprietary codebases; it is a
  small, teaching-application-based benchmark.
- It cannot prove anything about languages outside Node.js/React.
- Seeded secrets are synthetic; detection of synthetic secrets may not
  generalise to real secret formats.

These limits are threats to validity (§10), stated here in advance.

## 5. Metrics

All metrics are computed per finding class and overall, so a gain in one
class cannot hide a loss in another. Definitions are fixed here so they
cannot be redefined after seeing results.

### 5.1 Detection accuracy — precision, recall, F1, false-positive rate

For a fixed finding class, with TP = true positives, FP = false
positives, FN = false negatives, TN = true negatives (where TN is
meaningful — see note):

- **Precision** = TP / (TP + FP). *What fraction of reported findings are real?*
- **Recall** = TP / (TP + FN). *What fraction of real findings were reported?*
- **F1** = 2 × (Precision × Recall) / (Precision + Recall).
- **False-positive rate (FPR)** = FP / (FP + TN) where TN is defined;
  where TN is not well-defined for a class (e.g. SAST over arbitrary
  code), the plan reports **false positives per repository** and
  **precision** instead, and says so explicitly. No FPR will be computed
  from an invented TN count.

*Note on TN:* for dependency findings, TN can be defined (non-vulnerable
pinned packages correctly not flagged). For SAST and secrets over free
text, TN is not well-defined, so FPR will not be reported for those
classes; precision and FP-per-repo will be used instead.

### 5.2 Efficiency — time-to-scan

- **Time-to-scan** per repository: wall-clock time from scan start to
  ranked list produced, measured on the evaluation machine (§8),
  reported as median and range across runs (minimum three runs per
  repository; the number of runs will be recorded in RESULTS.md).
- Reported separately for: (a) each baseline tool alone, and
  (b) the full RiskScope pipeline, so the overhead of correlation and
  reachability is visible.

### 5.3 Prioritisation quality

- **% of reachable-critical findings in the top 10:** for each
  repository, the share of findings labelled *reachable* and *critical*
  (critical = highest severity band in the advisory, or the top band of
  the scoring function — the band definition will be recorded in
  RESULTS.md) that appear in the first 10 ranked items. Reported per
  repository and as a mean across repositories.
- **NDCG-style ranking check (NDCG@10):** Normalised Discounted
  Cumulative Gain at rank 10, with graded relevance: a finding's gain is
  graded by (severity band × reachability), so a reachable-critical
  finding contributes more than an unreachable-low one. The exact gain
  table will be fixed before the evaluation runs and recorded in
  RESULTS.md; it will not be tuned after seeing results. NDCG@10 is
  computed identically for RiskScope and for every baseline ranking, so
  the comparison is like-for-like.
- **Triage item count:** the number of items (grouped findings for
  RiskScope, individual alerts for baselines) a developer must review to
  cover the same set of distinct underlying problems — used for H2/H6.

### 5.4 Human judgement — structured reviewer check (explainability)

Automated metrics cannot judge whether a ranking is *understandable*.
A small structured check will therefore be run:

- **Reviewers:** 2–3 people (peers and/or the supervisor; to be named in
  RESULTS.md). They are not the author.
- **Task:** for a sample of findings (fixed sample, chosen before the
  review), each reviewer reads the finding with its published score and
  evidence, and records: (a) can they recompute the score from the shown
  evidence? (yes/no), (b) do they agree with the ranking relative to two
  neighbouring findings? (agree/disagree + one-line reason).
- **Reporting:** agreement rate and recomputation rate, with the raw
  reviewer notes summarised. This is a *small-sample qualitative check*,
  not a user study, and will be described as such.

## 6. Baselines

Each baseline is run on the same benchmark, with the same tool versions
recorded in §8. "Dependabot-equivalent" is defined precisely, because
Dependabot itself is a hosted GitHub service and cannot be run locally
on the benchmark in the same way.

| ID | Baseline | Definition |
|---|---|---|
| BL-1 | Semgrep alone | Semgrep CLI run on each repo with the project's chosen rule set (rule set and version recorded in RESULTS.md), findings ranked by Semgrep's own severity, top 10 taken in that order. |
| BL-2 | OSV-Scanner alone | OSV-Scanner run on each repo's manifests/lockfiles, findings ranked by advisory severity, top 10 taken in that order. |
| BL-3 | Dependabot-equivalent | OSV-Scanner results (BL-2) presented as a dependency-alert list ranked by severity — i.e. the dependency-only, severity-ranked list a Dependabot-style alert view would show — because Dependabot's hosted alerting cannot be reproduced locally on these repos. This equivalence and its limits will be stated in RESULTS.md; no claim will be made that Dependabot itself was run. |
| BL-4 | Severity-only combined | The union of BL-1 + BL-2 (+ secret-scanner output) ranked by severity alone, with no correlation and no reachability — the "what you get if you run the tools and sort by severity" reference. This is the primary comparator for H1. |
| BL-5 | RiskScope (full) | The full RiskScope pipeline: same underlying findings, plus correlation and reachability prioritisation. |

**Fairness rules:** the same finding sources feed BL-4 and BL-5, so any
difference is attributable to correlation/reachability, not to a
different detector. Tool versions and rule sets are identical across
baselines and RiskScope runs.

## 7. Ablation Study

To attribute any improvement to a specific component, RiskScope will be
run in four configurations on the same benchmark:

| Config | Reachability | Correlation | Purpose |
|---|---|---|---|
| AB-0 | Off | Off | Equivalent to BL-4 (sanity check: AB-0 and BL-4 must agree). |
| AB-1 | On | Off | Isolates the effect of reachability (H1, H3). |
| AB-2 | Off | On | Isolates the effect of correlation (H2, H4). |
| AB-3 | On | On | Full RiskScope (BL-5). |

If AB-1 shows no gain but AB-3 does, the gain is attributable to
correlation (or interaction), not reachability — and will be reported
that way. If AB-1 *loses* recall (H3 fails), that loss will be reported
even if AB-3's ranking looks good, because a ranking that hides real
findings is not a success.

## 8. Reproducibility

The following will be recorded in `research/RESULTS.md` at evaluation
time (they are *requirements on the future run*, not facts about a run
that has happened):

1. Evaluation machine: hardware, OS, and relevant resource limits.
2. Every tool version: RiskScope commit hash, Semgrep version, OSV-Scanner
   version, OSV data snapshot date, rule-set version/commit.
3. The frozen benchmark: repository list, commit hashes or archive
   hashes, and the frozen label set (§4.3).
4. Exact commands run for each baseline and each ablation configuration.
5. Raw outputs retained (finding lists per repo per configuration),
   so any metric can be recomputed.
6. The NDCG gain table fixed before the runs (§5.3).
7. Any deviation from this plan, with reason and date.

A reader with the same benchmark and versions should be able to
reproduce the reported numbers. If they cannot, the evaluation has
failed its reproducibility requirement, and that will be stated in
RESULTS.md.

## 9. Ethics

1. **No real credentials.** All seeded secrets are synthetic and clearly
   fake. No real API key, token, or password will be used, committed, or
   published at any point.
2. **No real personal data.** Benchmark repositories are teaching
   applications, starters, or synthetic constructions. No real user's
   code or data will be scanned.
3. **No live-system testing.** No scan will be run against a live
   production system, a real organisation's repository, or any system
   without authorisation. Evaluation targets are local copies of the
   benchmark only.
4. **Vulnerable teaching applications stay local.** Deliberately
   vulnerable applications (DVNA / Juice Shop-style) will be run only
   locally for evaluation, never exposed to a network, and never deployed.
5. **Responsible handling of findings.** Any genuine vulnerability found
   in a third-party component during the work will be reported through
   the appropriate channel (advisory / maintainer) rather than published
   as an exploit; the evaluation's own findings are about the benchmark,
   not about live systems.
6. **Honest reporting.** Null and negative results will be reported
   (see §10 and [Research Gap](RESEARCH_GAP.md) §5.2). Metrics will not
   be redefined after results are seen.

## 10. Threats to Validity

Stated before the experiment, so they cannot be added as excuses afterwards.

| # | Threat | Mitigation / acknowledgement |
|---|---|---|
| V-1 | Small, teaching-application benchmark — results may not generalise to real codebases. | Acknowledge explicitly; do not claim generalisation beyond Node.js/React teaching-style apps. |
| V-2 | Labelling bias — reachability labels depend on manual review, which may be wrong or may (unconsciously) favour RiskScope's approach. | Labels frozen before running RiskScope (§4.3); *uncertain* category; second-reviewer check. |
| V-3 | Seeded secrets and seeded SAST patterns are easier to detect than naturally occurring ones. | Report SEED-B results separately from VULN-A; do not pool them into a single headline number. |
| V-4 | Tool-version drift — OSV data and Semgrep rules change over time, so a later re-run may give different numbers. | Record snapshot dates and versions (§8); re-runs use the recorded versions where possible. |
| V-5 | NDCG gain table is a researcher choice; a different table could change the ranking result. | Fix the table before running; report the raw top-10 composition alongside NDCG so the result does not depend on the table alone. |
| V-6 | The structured reviewer check (§5.4) is small-sample and qualitative. | Report it as such; do not present reviewer agreement as a statistical result. |
| V-7 | The author built both RiskScope and the benchmark, creating a risk of (unconscious) tuning to the benchmark. | Ablation (§7) and frozen labels (§4.3) limit this; the risk is disclosed here rather than hidden. |

## 11. Reporting — RESULTS.md (later phase)

When the evaluation is run, results will be recorded in
`research/RESULTS.md` with, as a minimum:

1. The reproducibility record (§8).
2. Per-repository, per-configuration metric tables (§5) — raw numbers,
   not only means.
3. Hypothesis-by-hypothesis verdicts (supported / not supported /
   inconclusive), each tied to its target in §2.
4. Ablation results (§7).
5. False-negative analysis for H3 (which reachable findings, if any,
   were lost, and why).
6. The structured reviewer check (§5.4) — rates and summarised notes.
7. Threats to validity (§10) revisited in light of what actually happened.
8. Deviations from this plan, with reasons.

**No results will be added to this plan document.** This plan is frozen
as a plan; results live in RESULTS.md.

## 12. Decisions

| Decision | Owner | Date / status |
|---|---|---|
| Benchmark will be 9–13 Node.js/React repos (VULN-A + CLEAN-A + SEED-B) as specified in §4.1; final repo list to be recorded in RESULTS.md at construction time. | Abhay Kumar | 26 Nov 2026 — decided |
| "Dependabot-equivalent" (BL-3) is defined as the OSV-Scanner severity-ranked dependency list, because Dependabot's hosted service cannot be run locally on the benchmark; no claim that Dependabot itself was run will be made. | Abhay Kumar | 26 Nov 2026 — decided |
| NDCG gain table will be fixed before the evaluation runs and recorded in RESULTS.md; it will not be tuned after seeing results. | Abhay Kumar | 26 Nov 2026 — decided |
| All seeded secrets will be synthetic; no real credential will be used at any point. | Abhay Kumar | 26 Nov 2026 — decided |
| Results will be recorded only in `research/RESULTS.md`, in a later phase; this plan contains no results. | Abhay Kumar | 26 Nov 2026 — decided |
