# RiskScope — Frontend (Phase 1 shell)

React 18 + TypeScript 5 + Vite 5 + Tailwind CSS 3 single-page application.
Phase 1 scope only: authentication, repository submission (public GitHub
URL / ZIP upload / private-repo picker), scan list, and scan detail with
5-second polling. **No findings explorer, dashboard charts, or reports
yet — those arrive in Phases 2–4.**

## Run

```bash
npm install
npm run dev        # http://localhost:5173
npm run build      # tsc -b && vite build
npm run test       # Vitest
npm run lint       # ESLint
npm run preview    # serve the production build
```

Node 24 / npm 10 verified on the build VM.

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `VITE_API_URL` | `http://localhost:8000/api/v1` | Backend API base URL |

Copy `.env.example` to `.env` to override it locally. The value is baked
in at build time (Vite `import.meta.env`).

## Auth model (ARCHITECTURE.md §3.2 rule 3, §7)

- The **access token lives in memory only** (`src/store/auth.tsx` +
  `src/api/client.ts`). It is never written to `localStorage` or
  `sessionStorage`.
- The **refresh token is an HttpOnly cookie** set by the backend. Refresh
  (`POST /auth/refresh`) and logout use `credentials: 'include'`. On a
  401 the client tries one silent refresh and retries the request once.
- "Sign in with GitHub" is a full-page navigation to
  `GET /auth/github`; the backend owns the whole OAuth flow.

## API contract notes

The client is written against ARCHITECTURE.md §9 (base `/api/v1`) and
SRS §6.2. The backend is being built in parallel, so the client is
tolerant: unknown/missing fields are optional in `src/types/`, backend
`detail` strings are surfaced to the user, and a few endpoints are
assumed — confirm them against the live `/openapi.json` when the backend
is up:

| Assumed / fallback | Used by |
| --- | --- |
| `POST /auth/verify-email` (fallback `GET /auth/verify-email?token=`) | Verify email page |
| `POST /auth/password-reset`, `POST /auth/password-reset/confirm` | Reset password page |
| `POST /auth/change-password` | Settings |
| `GET /github/repos` — a 404/501 means "not available yet" and the UI shows the Connect GitHub state, never a fake list | Submit → Private repository tab |
| `GET /auth/sessions`, `DELETE /auth/sessions/{id}` — 404/501 shows an honest "not available yet" note | Settings → Sessions |
| `GET /scans` — 404 falls back to aggregating each repository's scan history | Scan list |
| `POST /repos` / org-scoped `POST /organizations/{org_id}/repositories` — the client prefers the org route when the user has an organisation, else the short route | Repository submission |

## Structure

```
src/
  api/        # typed fetch client (client.ts) + one module per resource
  components/ # Alert/Spinner/EmptyState/Field, StatusBadge, ScanTimeline
  hooks/      # usePolling (5 s while a scan is active)
  lib/        # validation: password policy, GitHub URL, ZIP size, dates
  pages/      # Login, Register, VerifyEmail, ResetPassword,
              # SubmitRepo, Scans, ScanDetail, Settings
  store/      # auth state (access token in memory only)
  types/      # mirrors of the OpenAPI contract
```

## What was NOT tested live

At build time the backend was not running on this VM
(`http://localhost:8000` unreachable, backend directory not present —
built in parallel by another worker). Verified instead:

- `npm run build`, `npm run lint`, `npm test` (Vitest + Testing Library,
  mocked fetch — no live backend).
- `vite preview` smoke test against the built bundle (serves the SPA;
  API calls fail honestly with the backend down and the UI shows its
  error states).

Live backend integration (register → verify → login → submit → poll)
and live GitHub OAuth still need the backend up. See the Phase 1 report
for the exact status.
