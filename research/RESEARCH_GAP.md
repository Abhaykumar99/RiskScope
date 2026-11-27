# RiskScope — Research Gap Analysis

| Field | Value |
|---|---|
| Project | RiskScope — B.Tech Final-Year Cybersecurity Project |
| Author | Abhay Kumar |
| Phase | Phase 0 — Documentation only |
| Status | Draft for review; no experiment has been run, no result is claimed |
| Related documents | [SRS](../docs/SRS.md) · [Architecture](../docs/ARCHITECTURE.md) · [Threat Model](../docs/THREAT_MODEL.md) · [Evaluation Plan](EVALUATION_PLAN.md) |
| Date | 26 November 2026 |

> **How to read this document.** It distinguishes, throughout, between
> **established** claims — documented behaviour of a named tool, which a
> reader can verify from that tool's own documentation — and **hypotheses**
> — claims RiskScope will *test* in its evaluation, which are not yet
> established. No academic papers are cited, because no literature survey
> of published papers has been conducted for this document; the gap analysis
> is grounded in the tools' own documented behaviour. No version numbers,
> benchmark scores, or market statistics are stated for any tool, because
> none were verified for this document.

---

## 1. Problem Statement

Modern JavaScript/TypeScript applications (the focus of RiskScope: Node.js
and React projects) accumulate vulnerabilities from three directions at
once:

1. **Dependencies** — a vulnerable version of a transitive package.
2. **First-party code** — an insecure pattern in the application's own
   source (injection, weak cryptography, insecure configuration).
3. **Secrets** — a credential committed to the repository.

A developer who runs one tool per direction receives three separate lists,
each ranked by its own logic, with no account of whether a vulnerable
dependency is actually *reachable* from the application's code, no single
explanation of why an item deserves attention first, and no way to tell
whether two findings are the same underlying problem seen twice. The
practical result, reported informally by practitioners and visible in the
design of the tools themselves, is alert fatigue: long lists, unclear
priorities, and fixes applied in the wrong order.

RiskScope's central question is whether *correlating* those three evidence
sources and *prioritising by reachability* produces a materially better
ordered list than the tools produce separately — and whether that can be
done transparently, cheaply, and in a way a student or small team can
actually run.

## 2. What the Existing Tools Do Well

This section describes documented capabilities only. Wording is kept to
what each tool's own documentation states it does; capabilities are not
ranked against each other, and no performance claim is made.

### 2.1 GitHub Advanced Security (including Dependabot and CodeQL)

**Established — documented behaviour.**

- **Dependabot** monitors a repository's dependency manifests and
  lockfiles, and opens pull requests that update a dependency to a version
  in which a known vulnerability is fixed. It also offers grouped updates
  and, in its alerts view, surfaces known vulnerabilities in dependencies.
- **CodeQL** is a static-analysis engine: it builds a database from source
  code and runs queries (including the community-maintained query suites)
  that model data flow — for example, tracing untrusted input to a
  dangerous sink — and reports matching patterns as code-scanning alerts.
- **Secret scanning** (part of GitHub Advanced Security) scans repository
  contents for token patterns from partner providers and alerts the
  repository owner; it can also push-protect, blocking a push that contains
  a recognised secret.
- These capabilities are integrated into the GitHub pull-request and
  alerts workflow, so a finding appears where the developer already works.

**What this establishes:** dependency updating, data-flow static analysis,
and secret detection are each mature, documented capabilities, and their
integration into the hosting platform is a genuine strength.

### 2.2 Snyk

**Established — documented behaviour.**

- Snyk scans dependencies (including transitive dependencies, from
  manifests and lockfiles) against its vulnerability database, scans
  first-party code with its static-analysis product, scans container images
  and infrastructure-as-code, and scans for secrets.
- It assigns each vulnerability a priority score that combines severity
  with factors such as exploit maturity and reachability signals where the
  product supports them, and it offers fix guidance including automated
  pull requests.
- It is offered as a hosted service with IDE, CLI, and CI integrations.

**What this establishes:** a single vendor can and does combine
dependency, code, container, and secret scanning, and does attach a
composite priority to findings. The *existence* of that combination is
established; its accuracy, transparency, and cost are not assessed here.

### 2.3 Semgrep

**Established — documented behaviour.**

- Semgrep is a static-analysis tool that matches code against patterns
  (rules) written in a YAML-based rule language, and also supports
  taint-tracking rules that follow data from a source to a sink.
- Its rule registry is community-maintained and openly browsable; users
  can write custom rules for their own codebase.
- It runs as a CLI and in CI, and can scan a repository without sending
  code to a hosted service (local execution is a documented mode).

**What this establishes:** pattern- and taint-based static analysis can
be fast, locally runnable, and customisable, with an open rule corpus a
student can read and modify.

### 2.4 OSV-Scanner

**Established — documented behaviour.**

- OSV-Scanner is a command-line scanner that reads a project's manifests
  and lockfiles and queries the OSV (Open Source Vulnerabilities) database
  — an open, distributed vulnerability database that aggregates advisories
  from multiple ecosystems — for known vulnerabilities affecting the exact
  installed versions.
- It is open source, free to run locally, and produces machine-readable
  output. It also supports scanning a container image's package inventory
  and, in its documented modes, a source tree's lockfiles.

**What this establishes:** accurate, open dependency-vulnerability
lookup for exact installed versions is freely available, with no account
or hosted service required.

### 2.5 Summary: the state of the art, as documented

| Capability | GitHub Adv. Security | Snyk | Semgrep | OSV-Scanner |
|---|---|---|---|---|
| Dependency vulnerability detection | Yes (Dependabot) | Yes | No (not its role) | Yes |
| Static analysis of first-party code | Yes (CodeQL) | Yes | Yes | No |
| Secret detection | Yes | Yes | Partial (rules can match secrets) | No |
| Automated fix PRs | Yes (Dependabot) | Yes | No | No |
| Local / offline-capable execution | Partial (CodeQL CLI exists; hosted features need GitHub) | Partial (CLI exists; hosted service is central) | Yes | Yes |
| Open rule / database corpus | Partial (CodeQL queries are open; Dependabot data derives from the GitHub Advisory Database) | No (proprietary database/scoring) | Yes (open rule registry) | Yes (open OSV database) |
| Reachability-aware prioritisation | Limited / partial (see §3.1) | Claimed as a scoring factor (see §3.1) | No (rule match only) | No |
| Transparent, reproducible scoring | Partial | No (proprietary score) | Yes (rule is the explanation) | N/A (reports severity from the advisory) |

*Table note:* "Yes / No / Partial" records whether the capability is a
documented feature of the tool, not how well it performs. Performance is
an evaluation question, not a documentation claim.

---

## 3. Where They Fall Short — the Gap

Each gap below is labelled **established** (it follows from the tools'
documented design) or **hypothesis** (it is a claim RiskScope will test,
not a fact asserted here).

### 3.1 Gap 1 — Reachability-aware prioritisation is partial, opaque, or absent

**Established.** OSV-Scanner reports that a vulnerable version is
*installed*; it does not determine whether the vulnerable function is
*called* by the application. Semgrep reports that a pattern *matches*; it
does not determine whether a vulnerable dependency is reachable from that
match. Dependabot alerts on a vulnerable dependency version; whether the
vulnerable code path is exercised by the application is not part of the
alert as documented. CodeQL does perform data-flow analysis, which is a
form of reachability *within first-party code*, but that is not the same
as dependency reachability (whether application code reaches a vulnerable
function in a third-party package). Snyk documents reachability as an
input to its priority score, but the score itself is proprietary: the user
cannot inspect the exact computation or reproduce it independently.

**Hypothesis (H-reach).** A transparent reachability check — a static
call/import graph from application entry points to the vulnerable
dependency function — will move genuinely exploitable findings up the
ranking and push unreachable ones down, measurably improving the quality
of the top-10 list compared with severity-only ranking. This is a
*hypothesis to test*, not an established fact; reachability analysis is
known to be hard in dynamic languages (dynamic imports, reflection,
framework magic), and the evaluation must measure both its wins and its
false negatives (see [Evaluation Plan](EVALUATION_PLAN.md) §5–§6).

### 3.2 Gap 2 — No transparent, explainable, reproducible scoring

**Established.** Where a composite priority score exists (Snyk's priority
score; GitHub's alert presentation), its exact formula is not published in
a form the user can recompute by hand. Where scoring is transparent
(OSV-Scanner reports the advisory's severity; Semgrep reports the matched
rule), there is no *combined* score across tools at all — the user must
reconcile severities from different systems themselves.

**Hypothesis (H-explain).** A scoring function whose inputs (severity,
reachability, exploit availability as recorded in the advisory, and
whether the finding is corroborated by more than one source) and weights
are published alongside every finding — so that any reader can recompute
the score from the finding's own evidence — will be judged more
trustworthy and more actionable by evaluators than a black-box score,
without a loss in ranking quality. RiskScope's concrete instance of such
a function is the SRS formula (SRS §3.5, FR-26/FR-27): five inputs
(Severity 0.35, Reachability 0.20, Exploitability 0.15, Exposure 0.15,
Confidence 0.15), each shown with its value and source on every finding
so the score can be recomputed by hand. The evaluation tests whether
that transparency is usable in practice (§5.4 of the evaluation plan),
not whether the particular weights are optimal — the weights are a
design choice, not a research finding. Trust and actionability are human
judgements; the evaluation plan therefore includes a small structured
review by evaluators, not only automated metrics
(see [Evaluation Plan](EVALUATION_PLAN.md) §5.4).

### 3.3 Gap 3 — Evidence is not correlated across SAST, dependencies, and secrets

**Established.** Each tool reports its own findings in its own format and
ranking. A vulnerable dependency, a SAST finding in the code that calls
it, and a hard-coded credential for the service it talks to are three
separate alerts in three separate lists (or, in a single-vendor product,
separate sections of one dashboard). None of the tools documented above
publishes a general mechanism that merges these into one finding — "this
vulnerable library is called from this tainted flow, using this leaked
credential" — with a single priority.

**Hypothesis (H-corr).** Correlating findings that share a file, a
dependency, or a data flow into a single grouped finding will reduce the
number of items a developer must triage, and will surface combinations
that are more severe than any single finding alone. This must be tested
against the risk of *over-merging* (hiding distinct problems inside one
group), which the evaluation measures as a recall/precision trade-off
(see [Evaluation Plan](EVALUATION_PLAN.md) §6, ablation).

### 3.4 Gap 4 — Cost and access for students and small teams

**Established.** GitHub Advanced Security (including CodeQL at scale and
secret scanning with push protection) is a paid feature for private
repositories on paid GitHub plans; its availability on free accounts is
limited to public repositories and a defined free tier, as documented by
GitHub. Snyk is a commercial hosted service with a free tier whose limits
are set by the vendor. By contrast, Semgrep and OSV-Scanner are open
source and free to run locally, but they each cover only one part of the
problem (§2), so a student who wants the full picture must assemble and
maintain a pipeline of several tools.

**Hypothesis (H-cost).** A pipeline built only from free, locally
runnable, open components (OSV-Scanner, Semgrep, and RiskScope's own
correlation/reachability layer) can achieve ranking quality close to a
commercial combined offering on a small labelled benchmark, at zero
marginal cost and without sending code to a hosted service. "Close to" is
defined numerically in the evaluation plan as a target, not a result
(see [Evaluation Plan](EVALUATION_PLAN.md) §5).

### 3.5 Gap 5 — False-positive burden is borne by the user, with no shared remedy

**Established.** Static analysis and secret scanning are known to produce
false positives; each tool documents its own suppression mechanisms
(inline comments, ignore files, alert dismissal) that operate *per tool*.
There is no documented mechanism in the tools above that uses agreement
between independent evidence sources to suppress a finding — for example,
treating a secret-pattern match as more likely genuine when the same file
also shows the secret being used, or less likely when it appears only in
a test fixture.

**Hypothesis (H-fp).** Requiring corroboration (or explicitly recording
its absence) for low-confidence finding classes will reduce the
false-positive rate on the benchmark without a proportionate loss of
recall. The evaluation must report precision and recall *separately* for
each finding class, so that a gain in one class cannot hide a loss in
another (see [Evaluation Plan](EVALUATION_PLAN.md) §5.1).

---

## 4. The Gap, Stated Plainly

No single documented tool combines **all four** of the following, in a
form a student or small team can run locally for free:

1. Dependency, SAST, and secret findings in **one** correlated list;
2. **Reachability-aware** prioritisation of dependency findings;
3. A **transparent, reproducible** score attached to every finding, with
   its evidence shown;
4. **Local, free, open-component** execution with no code leaving the
   user's machine for the analysis itself.

Commercial products cover (1) and partly (2), but not (3) or (4).
Open tools cover (4) and parts of (1), but not (2) or (3) in combination.
That combination — not any single technique — is the gap RiskScope
addresses.

## 5. Research Question and Claimed Contribution

### 5.1 Research question

> **RQ.** For Node.js/React applications, does correlating dependency,
> static-analysis, and secret findings and prioritising them by
> reachability, using only free locally-runnable components and a
> published scoring function, produce a more actionable ranked finding
> list — measured by precision, recall, false-positive rate, and the
> concentration of reachable-critical findings in the top 10 — than
> running the underlying scanners separately and ranking by severity
> alone?

### 5.2 Claimed contribution (framed as a hypothesis)

RiskScope's claimed contribution is **not** a new scanner engine and
**not** a new vulnerability database. It is:

1. **A correlation and prioritisation layer** over OSV-Scanner,
   Semgrep, and secret scanning, with a published, recomputable scoring
   function and a static reachability check for Node.js/React code; and
2. **An evaluation** of that layer on a labelled benchmark the project
   itself constructs (see [Evaluation Plan](EVALUATION_PLAN.md) §4),
   reporting precision, recall, false-positive rate, ranking quality,
   and scan time against severity-only and single-tool baselines, with
   ablation of the reachability and correlation components.

The contribution is a hypothesis until the evaluation is run. If the
evaluation shows no improvement — or shows that reachability analysis
costs more in false negatives than it gains in ranking — that is a valid
research outcome, and it will be reported as such in
`research/RESULTS.md` (see [Evaluation Plan](EVALUATION_PLAN.md) §9).

### 5.3 What RiskScope does not claim

- It does not claim to find vulnerabilities that OSV, Semgrep, or secret
  scanning cannot find; its value, if any, is in ordering and grouping
  what those tools find.
- It does not claim its scoring function is optimal, only that it is
  published and reproducible.
- It does not claim commercial tools are inaccurate; it claims their
  scoring is not independently reproducible by the user, which is a
  different (and documented) property.
- It does not claim results for languages or frameworks outside the
  evaluation's scope (Node.js/React, per the evaluation plan).

---

## 6. Decisions

| Decision | Owner | Date / status |
|---|---|---|
| Gap analysis is grounded in tools' documented behaviour only; no published papers are cited because no paper survey was conducted for this document. A paper survey may be added in a later phase and, if so, will be a separate section with full citations. | Abhay Kumar | 26 Nov 2026 — decided |
| No version numbers, benchmark scores, or market statistics are stated for any tool in this document, because none were verified. | Abhay Kumar | 26 Nov 2026 — decided |
| The evaluation scope is Node.js/React only; other ecosystems are out of scope for the claimed contribution. | Abhay Kumar | 26 Nov 2026 — decided |
| If the evaluation shows no improvement from correlation/reachability, that null result will be reported, not hidden. | Abhay Kumar | 26 Nov 2026 — decided |
