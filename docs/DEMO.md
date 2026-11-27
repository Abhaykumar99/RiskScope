# RiskScope — Demo Walkthrough (for the 2026-11-27 presentation)

This is the live demo Abhay can run on his laptop or on this VM. Every step
below was already run end-to-end during the marathon (Phases 1 and 4); the
"expected" values are the numbers those runs actually produced. Live OSV
data drifts over time, so advisory IDs/counts may differ by one or two on a
later run — the shape of the demo (18 findings, top risk 9.03) is what to
check, not an exact advisory list.

> **Status note (updated 2026-11-27 ~03:15 IST):** the Phase 6 formal
> evaluation **RAN** on the user's explicit go-ahead ("Haan, evaluation
> chalao", 02:53 IST) — real measured numbers are in
> `research/RESULTS.md` and `docs/FINAL_REPORT.md` §3: precision **0.889** /
> recall **1.000** / F1 **0.941** (16 TP, 2 FP, 0 FN), NDCG@10 **0.9663** vs
> severity-only **0.9225**, median scan **9.04 s**. Honest limits to state
> if asked: benchmark is only 3 repos (planned 9–13), H1 is supported but
> weak (n=1), and H2/H4/H6 were **not** supported. The demo below does not
> depend on the evaluation: it uses the same flows that were already
> verified live in Phases 1 and 4.

## 0. Prerequisites (already true on this VM)

- Python 3.12, Node 24, PostgreSQL 16 (cluster `main` on 5432), Redis 7.
- Python venv `~/workspace/.venv-vulnscope` with the backend deps installed.
- Database role `riskscope` owning databases `riskscope` /
  `vulnscope_test`; secrets only in `backend/.env` (mode 600).
- Docker is **not** needed for this demo (and cannot run on this VM — the
  sandbox blocks container namespaces). Docker verification is bypassed
  per the user's instruction (see `docs/PHASE1_REPORT.md` §5 for the laptop
  prompt).

## 1. Start the stack (two terminals, no Docker)

Terminal 1 — backend (port 8000; the E2E runs used 8001, same app):

```bash
cd ~/workspace/vulnscope/backend
CELERY_TASK_ALWAYS_EAGER=true RISKSCOPE_DEV_EMAIL_TOKENS=true \
  ~/workspace/.venv-vulnscope/bin/uvicorn app.main:app --port 8000
```

`CELERY_TASK_ALWAYS_EAGER=true` runs scans inline (no worker process
needed for the demo); `RISKSCOPE_DEV_EMAIL_TOKENS=true` returns the email
verification token in the register response so the demo works without SMTP.
Neither flag is for production. Check health:

```bash
curl http://127.0.0.1:8000/health
# {"status":"ok","api":"ok","db":"ok","redis":"ok"}
```

Terminal 2 — frontend (port 5173; the Vite dev server proxies `/api` to
the backend on 8000):

```bash
cd ~/workspace/vulnscope/frontend
npm install   # first time only; or npm ci
npm run dev
# open http://127.0.0.1:5173/
```

## 2. The 5-minute demo script

| Step | What to do | What the audience sees |
|---|---|---|
| 1 | Open http://127.0.0.1:5173/, click **Create account**, register with any email + a password meeting the policy (10+ chars, upper, lower, digit, special). | Registration succeeds; the verification token is shown in the API response (dev mode) — in production it arrives by email. |
| 2 | Verify the email, then sign in. | Dashboard (empty state): "No scans yet". |
| 3 | **Submit repository** → paste `https://github.com/octocat/Hello-World` and submit. | The scan fails with the exact message: "No package.json found — only Node.js/React projects are supported in v1.0". This is the honest-rejection path (FR-11), not a crash. |
| 4 | **Submit repository** → ZIP upload → choose `~/workspace/vuln-app.zip` (the labelled demo app: lodash 4.17.20, minimist 1.2.5, seeded `eval`/XSS/weak-crypto/command-injection patterns, a fake Slack token + fake private key, Dockerfile + CI misconfigurations). Start the scan. | Scan completes in ~10 s (measured 9–11 s). |
| 5 | Open the **Dashboard**. | 1 repository, 1 scan, **18 findings**: critical 1, high 7, medium 10; by risk band critical 1, high 9, medium 8. Top 10 riskiest, highest first. |
| 6 | Open the scan → **Findings**. Filter by severity **Critical**. | One finding: minimist prototype pollution, risk **9.03**. |
| 7 | Click the top finding. | Full detail: evidence, reachability chain (`src/index.js` imports it → **reachable**), the risk breakdown `9.8*0.35 + 10.0*0.20 + 7.0*0.15 + 10.0*0.15 + 7.0*0.15 = 9.03` (recomputable from the shown inputs), and fix guidance: "Upgrade minimist from 1.2.5 to 0.2.4 or later." |
| 8 | Click **Mark confirmed**. | Status changes to confirmed (audited triage). |
| 9 | **Generate PDF report** and **Generate JSON report**, then **Download** each. | PDF (~52 KB) and JSON (~124 KB, 18 findings, schema version 1) — both generated from exactly the data the UI shows. |

## 3. Talking points (what to say while clicking)

1. **"It finds real things, it doesn't invent them."** Every finding comes
   from a real engine (Semgrep 1.187.0, Gitleaks 8.24.3, OSV API) — the
   scan record lists the engine versions used.
2. **"It ranks by what matters, and shows its working."** Reachable +
   critical outranks unreachable + critical; every score shows its five
   inputs and the formula, so anyone can recompute it. The worked example
   in the SRS (lodash, 7.74) recomputes exactly.
3. **"It never runs your code."** Scanners are static; no `npm install`,
   no hooks (git clone runs with hooks disabled), no build steps. Secrets
   are redacted before they are stored or shown.
4. **"One scanner failing doesn't silently hide results."** If an engine
   fails, the scan is `partial` and names the failed engine; the dashboard
   shows a degraded banner.

## 4. If something goes wrong live

- **Backend won't start:** check Postgres is up (`pg_ctlcluster 16 main
  status`) and Redis answers (`redis-cli ping` → `PONG`); restart both,
  then `alembic upgrade head` in `backend/`.
- **Frontend shows "Could not load":** the backend must be on port 8000
  (the Vite proxy target). The E2E port 8001 works too, but only if the
  proxy target is changed to match.
- **Scan stays "queued":** eager mode is off — restart the backend with
  `CELERY_TASK_ALWAYS_EAGER=true`, or start a real worker
  (`celery -A app.tasks worker -Q scans,reports,maintenance`).
- **Findings count differs by 1–2:** live OSV data changes as advisories
  are published/withdrawn (CVE-2020-8203 for lodash 4.17.20 is already
  absent from live OSV data — see `docs/PHASE2_REPORT.md`). Say so; it is
  evidence the data is live, not canned.

## 5. What is NOT shown in this demo (honest limits)

- Docker Compose stack (bypassed — needs the laptop).
- Live GitHub OAuth login (bypassed — needs the laptop + a GitHub OAuth
  App); the demo uses email/password login and a public repo / ZIP upload.
- Score override (FR-28) and async reports for >100 findings (FR-39) —
  not implemented; triage and synchronous reports are shown instead.
- The formal evaluation numbers (precision/recall/NDCG) — these **can**
  now be quoted: precision 0.889 / recall 1.000 / F1 0.941, NDCG@10
  0.9663 vs severity-only 0.9225, median scan 9.04 s (see the status note
  at the top of this file; full record in `research/RESULTS.md`).
