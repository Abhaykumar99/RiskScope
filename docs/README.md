# RiskScope — Documentation Index

This is the index for all RiskScope documentation. It lists every document in the Phase 0 documentation set, gives a one-line description of each, and sets out the reading order for a reviewer or examiner.

**Phase 0 status:** this is documentation only. No application code has been built, no scan has been run, and no test has been executed. Nothing in these documents is a measured result for RiskScope.

---

## 1. Document index

| # | Document | What it covers |
|---|---|---|
| 1 | [`docs/SRS.md`](SRS.md) | Software Requirements Specification — functional and non-functional requirements, inputs, users, and acceptance criteria. |
| 2 | [`docs/ARCHITECTURE.md`](ARCHITECTURE.md) | System architecture — components (frontend, API, workers, database, queue), data flow, and technology choices. |
| 3 | [`docs/DATABASE.md`](DATABASE.md) | Database schema — tables, fields, relationships, and indexing for users, repositories, scans, and findings. |
| 4 | [`docs/THREAT_MODEL.md`](THREAT_MODEL.md) | Threat model — assets, attackers, threats (including malicious uploaded/scanned code), and mitigations. |
| 5 | [`docs/ROADMAP.md`](ROADMAP.md) | Phased plan, Phase 0–Phase 6 — scope, deliverables, tests, exit criteria, and risks for each phase. |
| 6 | [`research/RESEARCH_GAP.md`](../research/RESEARCH_GAP.md) | Research background — literature survey, what existing tools do, and the gap RiskScope addresses. |
| 7 | [`research/EVALUATION_PLAN.md`](../research/EVALUATION_PLAN.md) | Evaluation plan — benchmarks, test repositories, metrics (precision/recall, prioritisation quality, performance), and how the finished system will be judged. |

The project overview is the repository root [`README.md`](../README.md). It states what RiskScope is, the tech stack, the supported inputs, the Phase 0 status, and the next-phase summary.

## 2. Reading order

### 2.1 For a reviewer / examiner (recommended)

Read in this order — it follows the argument of the project from motivation to plan to proof:

1. **Repository root `README.md`** — what RiskScope is, in one page.
2. **`research/RESEARCH_GAP.md`** — why this project exists and what is missing in existing tools.
3. **`docs/SRS.md`** — what the system must do, stated as testable requirements.
4. **`docs/ARCHITECTURE.md`** — how the system is structured to meet those requirements.
5. **`docs/DATABASE.md`** — what data is stored, and how it is related.
6. **`docs/THREAT_MODEL.md`** — what can go wrong (including hostile scanned code), and how the design defends against it.
7. **`docs/ROADMAP.md`** — the phased plan from documentation to evaluation, and the rule that no phase is claimed complete without test evidence.
8. **`research/EVALUATION_PLAN.md`** — how the finished system will be judged, and against what.

### 2.2 For a developer starting implementation (Phase 1 onwards)

1. `docs/SRS.md` — requirements and acceptance criteria for the phase being built.
2. `docs/ARCHITECTURE.md` — component boundaries and interfaces.
3. `docs/DATABASE.md` — schema to implement.
4. `docs/ROADMAP.md` — the current phase's scope, deliverables, tests, and exit criteria.
5. `docs/THREAT_MODEL.md` — security constraints that apply to the code being written (especially input handling and worker isolation).
6. `research/EVALUATION_PLAN.md` — the metrics the implementation will eventually be measured against.

### 2.3 For a reader short on time

Read the root `README.md` (§1–§2, §6–§8), then `research/RESEARCH_GAP.md` (§1 and the gap summary), then `docs/ROADMAP.md` (§1 and the phase table). That gives the problem, the gap, and the plan in under fifteen minutes.

## 3. Conventions used across the documents

- **Numbered sections and tables** are used throughout so that any claim, requirement, or decision can be cited precisely (for example, "SRS §3.2" or "Roadmap Phase 3, exit criteria").
- **No placeholder content.** Where a decision is still open, the document names the decision, its owner, and the date by which it will be decided — it is never left as a bare "TODO".
- **No claimed results.** No document claims that a scan, test, integration, or benchmark has been run or passed. Targets and literature values are labelled as such. Measured results will only be recorded once the relevant phase has actually run them, with the evidence (test output, counts, environment) cited alongside.
- **Cross-references** use relative links to the file and section concerned. If a link points to a document that does not yet exist in the working copy, that document is part of the Phase 0 set listed in §1 and is being written in the same phase.

## 4. Document ownership and change control

| Document | Owner | Change rule |
|---|---|---|
| All documents in this index | Abhay Kumar (project author) | Changes after Phase 0 are recorded with a dated note in the document changed, stating what changed and why. Design changes that affect scope, security, or the evaluation plan are noted in `docs/ROADMAP.md` as well. |

## 5. Where the code will live (for reference only)

The implementation, when it begins in Phase 1, will live in `frontend/` (React + TypeScript + Tailwind CSS), `backend/` (Python FastAPI), and `workers/` (Celery scan workers). None of those directories exists yet in Phase 0, and their absence is intentional — see the root `README.md` §6.
