# RiskScope — Threat Model

| Field | Value |
|---|---|
| Project | RiskScope — B.Tech Final-Year Cybersecurity Project |
| Author | Abhay Kumar |
| Phase | Phase 0 — Documentation only |
| Status | Draft for review; no code, scan, or test has been run under this document |
| Related documents | [SRS](SRS.md) · [Architecture](ARCHITECTURE.md) · [Research Gap](../research/RESEARCH_GAP.md) · [Evaluation Plan](../research/EVALUATION_PLAN.md) |
| Date | 26 November 2026 |

> **Scope note.** This document is a design-time threat model. It describes
> threats, controls, and residual risks for the system *as specified* in the
> SRS and Architecture documents. It does **not** claim that any control has
> been implemented, tested, or verified. Any statement about a control being
> present refers to a requirement to be built, not to existing code.

---

## 1. Purpose and Method

### 1.1 Purpose

RiskScope analyses user-supplied code (uploaded archives and, where the SRS
permits, connected GitHub repositories) for dependency vulnerabilities,
secrets, and selected static-analysis findings, correlates the evidence,
prioritises it by reachability, and presents it in a web UI with PDF export.
Every one of those steps handles untrusted input, talks to third-party
services, or produces output that other people may act on. This document
identifies what can go wrong at each step, before any of it is built.

### 1.2 Method

The analysis uses:

- **STRIDE** (Spoofing, Tampering, Repudiation, Information Disclosure,
  Denial of Service, Elevation of Privilege) per threat — §4 and §5.
- **Attack trees** for the highest-risk attack paths — §6.
- **Trust boundaries** — §3.
- **A risk register** with likelihood / impact / residual risk — §7.
  Likelihood and impact are qualitative (Low / Medium / High) and are
  *design-time judgements*, not measured frequencies. They must be revisited
  after the evaluation phase (see [Evaluation Plan](../research/EVALUATION_PLAN.md)).

### 1.3 Assumptions and out-of-scope items

| # | Assumption / boundary | Basis |
|---|---|---|
| A1 | RiskScope is a student project deployed for evaluation, not a production SaaS. Multi-tenancy is limited; there is no public self-service sign-up beyond what the SRS specifies. | SRS § scope |
| A2 | The scanner runs untrusted code only inside an isolated execution environment (sandbox / container with no network egress except allow-listed services). The sandbox is a *requirement*, not a verified property at Phase 0. | SRS § security constraints; Architecture § execution isolation |
| A3 | GitHub and OSV are third-party services with their own authentication, rate limits, and terms of use. RiskScope must not attempt to evade them. | §5.7 |
| A4 | Users may upload archives and repository contents that are actively malicious. "Benign sample" is never assumed. | §2.2, threat actor T2 |
| A5 | PDF reports may be shared outside RiskScope (e.g. emailed to a team). Anything in a report must be safe to disclose to its intended recipient. | §5.10 |
| A6 | No real production credentials, real customer code, or real personal data are used during development or evaluation. Evaluation uses seeded / synthetic data only. | [Evaluation Plan](../research/EVALUATION_PLAN.md) §7 |

**Out of scope:** physical security of the host, security of GitHub/OSV
infrastructure itself, and legal compliance advice. Those are noted where
they constrain design, but are not modelled as RiskScope threats.

---

## 2. System Overview (for threat modelling)

### 2.1 Assets

| # | Asset | Why it matters |
|---|---|---|
| AS-1 | User accounts, sessions, JWTs | Account takeover gives access to all of a user's scans and reports. |
| AS-2 | Uploaded archives / repository contents | Untrusted code; may contain malware, secrets, or exploit payloads aimed at the scanner. |
| AS-3 | Scan findings and reports (including PDFs) | May contain leaked secrets, file paths, and internal details. Disclosure harms the code owner. |
| AS-4 | GitHub OAuth / personal-access tokens and OSV/GitHub API credentials | Token theft gives access to the user's GitHub account / API quota. |
| AS-5 | Scanner host, sandbox, and job queue | Compromise turns RiskScope into an attack platform (SSRF, crypto-mining, botnet node). |
| AS-6 | Audit / scan logs | Contain findings, paths, and possibly secrets if logging is careless; also the evidence base for repudiation disputes. |
| AS-7 | Prioritisation / scoring logic and its inputs | Tampering silently changes which vulnerabilities a user sees first — a safety-relevant integrity failure. |
| AS-8 | Vulnerability database cache (OSV data) | Poisoning or stale data causes missed vulnerabilities (false negatives). |

### 2.2 Data flow summary

1. User authenticates → session/JWT issued.
2. User uploads a ZIP/tarball **or** connects a GitHub repository.
3. Archive is extracted in isolation; repository is cloned/fetched via API.
4. Dependency manifests are parsed; package names/versions are queried
   against OSV; SAST (Semgrep-equivalent) and secret scanning run on the
   extracted tree.
5. Findings are correlated, scored (including reachability), stored per-user.
6. User views findings in the UI; optionally exports a PDF report.
7. Scan artefacts are retained per the SRS retention rule, then deleted.

Each numbered step crosses at least one trust boundary (§3).

---

## 3. Trust Boundaries

### 3.1 Boundary diagram

```mermaid
flowchart TB
    subgraph Internet["Untrusted: Internet"]
        U[User browser]
        GH[GitHub API / repos]
        OSV[OSV API]
    end
    subgraph RiskScope["RiskScope trust boundary"]
        WEB[Web UI / API server]
        AUTH[Auth & session service]
        QUEUE[Scan job queue]
        DB[(Findings DB)]
        LOGS[(Audit logs)]
    end
    subgraph Sandbox["Isolated execution boundary"]
        EXT[Archive extractor]
        SCAN[SAST / secret / dep scanners]
        REACH[Reachability analysis]
    end
    U -->|HTTPS, JWT/session| WEB
    WEB --> AUTH
    WEB --> QUEUE
    QUEUE --> EXT
    EXT --> SCAN
    SCAN --> REACH
    SCAN --> DB
    WEB --> DB
    WEB --> LOGS
    WEB -->|OAuth token, scoped| GH
    SCAN -->|OSV queries only| OSV
    GH -.->|repo contents: UNTRUSTED| EXT
    U -.->|archive upload: UNTRUSTED| EXT
```

### 3.2 Boundary table

| # | Boundary | Trusted side | Untrusted side | What crosses it | Control family |
|---|---|---|---|---|---|
| B1 | Browser ↔ API server | API server | Browser / user input | Credentials, JWTs, upload metadata, finding IDs | Auth, input validation, CSRF/CORS |
| B2 | API server ↔ job queue / sandbox | API server, queue | Scanner workers | Job descriptors (repo URL, archive path, user ID) | Job signing, allow-listed job fields, per-user isolation |
| B3 | Sandbox ↔ host / network | Host, allow-listed APIs | Extracted code, scanner processes | Package queries, file reads | No egress except OSV/GitHub allow-list, no host mounts, resource limits |
| B4 | RiskScope ↔ GitHub | RiskScope (with user-scoped token) | GitHub API responses, repo contents | Tokens (out), repo files (in) | Least-privilege OAuth scopes, token encryption at rest, repo content treated as untrusted |
| B5 | RiskScope ↔ OSV | RiskScope | OSV API responses | Package name+version (out), vulnerability records (in) | Response validation, cache integrity, no secrets in queries |
| B6 | Findings DB ↔ UI / PDF export | DB, report generator | Report recipients, shared PDFs | Findings, file paths, code snippets | Per-user authorisation (IDOR controls), secret redaction, PDF sanitisation |
| B7 | Logs ↔ operators / storage | Log pipeline | Log contents (may embed findings) | Log lines | Secret redaction in logs, log access control |

**Rule applied throughout:** data crossing a boundary *into* RiskScope is
untrusted until validated; data crossing *out of* RiskScope is sensitive
until redacted / authorised.

---

## 4. Threat Actors

| ID | Actor | Capability | Motivation | Relevant threats |
|---|---|---|---|---|
| T1 | Unauthenticated remote attacker | Web requests only; no account | Account takeover, data theft, service abuse | §5.8, §5.9 |
| T2 | Malicious authenticated user / "malicious repo author" | Can upload archives and point RiskScope at attacker-controlled repos | Escape the sandbox, SSRF, steal tokens, attack other users' scans | §5.1–§5.6 |
| T3 | Curious / careless legitimate user | Own account only; may share reports or reuse passwords | Accidental disclosure of secrets in reports/logs; IDOR probing | §5.4, §5.8, §5.10 |
| T4 | Compromised dependency / supply-chain attacker | Can publish a malicious package or compromise a build dependency | Execute code in the scanner or in RiskScope's own build/deploy | §5.11 |
| T5 | Third-party service (GitHub / OSV) misuse or compromise | N/A (external); RiskScope must assume responses can be wrong or hostile | Data poisoning, quota exhaustion | §5.7 |
| T6 | Insider / operator with log or DB access | Read access to logs/DB | Disclosure of secrets in findings/logs | §5.4 |

The primary design driver is **T2**: RiskScope is *designed* to ingest and
execute analysis over attacker-controlled code. Any control that assumes
uploaded code is benign is a design error.

---

## 5. Threat Analysis by Area

For each threat: STRIDE category, likelihood (L) and impact (I) *before*
mitigation, mitigations mapped to controls, and residual risk *after*
mitigation. Likelihood/impact are qualitative Phase 0 judgements.

**Control naming:** C-xxx identifiers are used here so the SRS and test
plan can trace them. They are requirements, not implemented features.

### 5.1 SSRF — Server-Side Request Forgery

| Field | Detail |
|---|---|
| STRIDE | Spoofing / Information Disclosure / Elevation of Privilege |
| Description | An attacker supplies a repository URL, webhook/redirect target, or manifest reference (e.g. a dependency URL, a GitHub URL, an avatar/link field) that makes the RiskScope server issue HTTP requests to internal addresses (localhost, cloud metadata endpoints such as `169.254.169.254`, internal services, other tenants' services) and return or act on the response. |
| Attack paths | (a) Malicious repo URL pointing at an internal host; (b) redirect chain from an attacker-controlled server to an internal address; (c) URL parser differentials (e.g. `@`, `#`, encoded characters) bypassing an allow-list. |
| L / I (pre-mitigation) | **High / High** — the feature (fetch a user-supplied repo) is the attack surface, and a successful SSRF can reach the cloud metadata service and steal host credentials. |
| Mitigations | **C-SSRF-1** Fetch only from an explicit allow-list of hosts (e.g. `github.com`, `api.github.com`, `codeload.github.com`, OSV endpoints) — deny by default. **C-SSRF-2** Resolve DNS and validate the resolved IP against private/loopback/link-local ranges *after* resolution and re-validate on redirect; reject redirects to non-allow-listed hosts. **C-SSRF-3** No response body from a fetched repo is rendered to the user without parsing/validation; metadata-service responses are never treated as repo content. **C-SSRF-4** Scanner/sandbox egress blocked except the allow-list (defence in depth, boundary B3). **C-SSRF-5** Short fetch timeouts and response-size caps so SSRF cannot be used for slow internal probing. |
| Traces to | SRS C-03 (SSRF prevention, allow-listed hosts, metadata endpoint blocked), FR-08/FR-09 (repo URL validation, OAuth-scoped private access); Architecture § network isolation |
| Residual risk | **Medium** — allow-list + DNS re-validation substantially reduce the risk, but URL-parser edge cases and future allow-list additions are a standing review item. Any new outbound host requires a threat-model update. |

### 5.2 Zip-Slip / Path Traversal

| Field | Detail |
|---|---|
| STRIDE | Tampering / Elevation of Privilege |
| Description | A crafted archive contains entries such as `../../etc/cron.d/x`, absolute paths (`/etc/passwd`), or symlinks pointing outside the extraction directory. A naive extractor writes outside the sandbox, overwrites scanner/config files, or plants files later executed or served. |
| Attack paths | (a) `../` sequences in ZIP/tar entry names; (b) absolute-path entries; (c) symlink entries followed by a later entry writing through the link; (d) case/encoding tricks on case-insensitive filesystems. |
| L / I (pre-mitigation) | **High / High** — archives are attacker-controlled by design (actor T2); a successful traversal can overwrite code or configuration. |
| Mitigations | **C-ZIP-1** Extract only with a traversal-safe extractor: reject absolute paths and any entry whose canonicalised destination is outside the extraction root. **C-ZIP-2** Do not follow symlinks during extraction; reject or skip symlink entries and hard links. **C-ZIP-3** Extract into a fresh, per-scan, randomly-named directory with no pre-existing files. **C-ZIP-4** Run extraction as an unprivileged user inside the sandbox, with the extraction directory mounted read-only to other components except the scanner. **C-ZIP-5** Log rejected entries (name only, not content) for audit. |
| Traces to | SRS C-04 (archive-attack prevention), FR-10 (ZIP validation before extraction); Architecture § sandbox / extractor |
| Residual risk | **Low–Medium** — a correct canonicalisation check closes the classic cases; residual risk is in extractor-library bugs and filesystem edge cases, mitigated by sandboxing (defence in depth). |

### 5.3 Zip Bombs (decompression bombs / resource exhaustion)

| Field | Detail |
|---|---|
| STRIDE | Denial of Service |
| Description | A small archive expands to gigabytes (nested archives, highly compressible files, many small files, sparse entries), exhausting disk, memory, or CPU and denying service to other users or crashing the host. |
| Attack paths | (a) Classic nested ZIP bomb; (b) a single highly-compressible file; (c) millions of tiny files exhausting inodes / file handles; (d) a tar that expands slowly and holds a worker indefinitely. |
| L / I (pre-mitigation) | **Medium / High** — trivial to construct; impact is availability of the whole service if workers share a host/disk. |
| Mitigations | **C-BOMB-1** Enforce limits *before and during* extraction, starting from the SRS values — proposed 200 MB upload (FR-10), compression ratio above 100:1 rejected, more than 10,000 entries rejected, total extracted size above the configured limit rejected (C-04) — plus maximum per-file size and maximum nesting depth; reject and delete the job when any limit is exceeded. **C-BOMB-2** Stream extraction with a running byte counter; abort as soon as a limit is crossed (do not extract-then-check). **C-BOMB-3** Per-scan disk quota and per-job CPU/time limits (per-scan timeout, proposed 30 minutes, FR-20); sandbox cgroup-style limits where the platform supports them. **C-BOMB-4** Per-user scan concurrency limits (proposed 2 concurrent scans, FR-14) and a global queue so one user cannot starve others. |
| Traces to | SRS C-04, FR-10, FR-14, FR-20, NFR-05 (scan performance), NFR-07 (concurrency); Architecture § job queue / sandbox limits |
| Residual risk | **Low–Medium** — limits bound the damage, but tuned limits are a trade-off: too tight and legitimate large repos fail; too loose and the bomb still hurts. Limits must be recorded as configuration and revisited in evaluation. |

### 5.4 Credential Leakage in Findings and Logs

| Field | Detail |
|---|---|
| STRIDE | Information Disclosure |
| Description | The scanner's job is to *find* secrets — API keys, tokens, passwords, private keys — in user code. Those secrets then exist in findings, reports, logs, and the database. Any place that stores, displays, logs, or exports a finding can leak the secret to someone who should not have it (another user, an operator, a PDF recipient, a log aggregator). |
| Attack paths | (a) Finding detail shows the full secret value; (b) a secret is written into an application log line (e.g. logging a file snippet); (c) a PDF report containing a secret is shared or stored insecurely; (d) a secret in a finding is returned via an API to the wrong user (combines with §5.8); (e) secrets persist in backups / deleted-scan remnants. |
| L / I (pre-mitigation) | **High / High** — the system deliberately collects the most sensitive data in the codebase; leakage is the difference between "scanner found a secret" and "scanner *published* a secret". |
| Mitigations | **C-SEC-1** Never store or display a full secret value: store and display only the redacted form specified in the SRS — first 4 characters with the remainder masked (SRS C-05, FR-17) — plus the location/evidence needed to fix it, not the value itself. **C-SEC-2** Redact secret-shaped strings in logs at the logging layer (structured logging with a redaction filter), not by relying on each call site. **C-SEC-3** PDF export applies the same redaction; reports carry a handling notice. **C-SEC-4** Findings are encrypted at rest where the platform supports it, and access is per-user authorised (§5.8). **C-SEC-5** Defined retention and secure deletion for scans, findings, and logs; deletion removes the finding and its redacted artefacts. **C-SEC-6** Operators/support do not get raw finding values by default; any exceptional access is logged. |
| Traces to | SRS C-05, NFR-03 (no credential/secret in logs), FR-17 (Gitleaks, redacted preview), FR-35 (scan log, secrets redacted), FR-40 (report retention); Architecture § data store / reporting |
| Residual risk | **Medium** — redaction reduces exposure but cannot eliminate it: a short secret may be guessable from its redacted form, and a file path + line number can let someone with repo access recover the secret themselves. The residual risk is accepted only for the *owner* of the code; disclosure to any other party must remain impossible by authorisation. |

### 5.5 Scanner Escape (sandbox escape / host compromise)

| Field | Detail |
|---|---|
| STRIDE | Elevation of Privilege / Tampering |
| Description | Malicious code in the scanned repository escapes the scanner's isolation — via a scanner/parser vulnerability, a malicious build step, a crafted file that exploits the SAST engine, or a misconfigured sandbox — and gains code execution on the host or access to other users' scans, tokens, or the database. |
| Attack paths | (a) A scanner plugin/parser bug triggered by a crafted source file; (b) dependency-install or build hooks (`postinstall`, `preinstall`) executed during analysis; (c) a vulnerability in the container/sandbox runtime; (d) a shared filesystem or shared network namespace between scans. |
| L / I (pre-mitigation) | **Medium / Critical** — exploitation requires a specific vulnerability, but the payoff is total compromise of the platform (AS-5). |
| Mitigations | **C-ESC-1** Never execute scanned code and never run install/build hooks; analysis is static (parse manifests, run SAST on source) unless a step is explicitly designed, sandboxed, and reviewed. **C-ESC-2** One sandbox per scan, destroyed afterwards; no shared writable filesystem, no shared network namespace, no host mounts. **C-ESC-3** Sandbox runs as an unprivileged user, with no network egress except the allow-list (§5.1), no access to RiskScope credentials, and resource limits (§5.3). **C-ESC-4** Scanners run with least privilege and pinned versions; scanner inputs are validated before being passed to the engine. **C-ESC-5** Host and sandbox runtimes are patched on a defined cadence; known scanner CVEs are tracked as part of the supply-chain process (§5.11). |
| Traces to | SRS C-02 (isolated scanning, sandbox destroyed after scan), FR-20 (per-scan resource limits); Architecture § sandbox design |
| Residual risk | **Medium** — isolation is defence in depth, but a sandbox is not a proof of security. Residual risk is bounded by "no credentials in the sandbox" (so even a successful escape yields no tokens) and by per-scan destruction. This is the highest residual-risk item and must be re-assessed whenever the sandbox technology changes. |

### 5.6 Malicious Repository Code Execution

| Field | Detail |
|---|---|
| STRIDE | Elevation of Privilege / Tampering |
| Description | Closely related to §5.5 but distinct: the *repository itself* is the weapon, not a scanner bug. The repo contains a `postinstall` script, a Git hook, a malicious `package.json` script, a crafted lockfile, or a dependency that executes on install — and RiskScope runs it during "dependency analysis" if any step installs, builds, or executes repo-controlled commands. |
| Attack paths | (a) `npm install` / `pip install` executing `postinstall`/`setup.py`; (b) a lockfile or manifest referencing a malicious script; (c) a Git submodule or hook executed on clone; (d) a "reachability" step that imports or executes application code to build a call graph. |
| L / I (pre-mitigation) | **High / High** — this is the default behaviour of package managers; it happens unless the design explicitly forbids it. |
| Mitigations | **C-MAL-1** Dependency analysis parses manifests/lockfiles as *data* (JSON/TOML/YAML parsing) — it never installs dependencies and never runs package-manager install/build scripts. **C-MAL-2** Git operations use `--no-checkout` / archive download where possible, and never execute hooks (`--no-hooks` / `core.hooksPath` disabled; clone into a directory where hooks cannot run). **C-MAL-3** Reachability analysis is static (call-graph / import-graph from source) and never imports or executes application code. **C-MAL-4** If any future feature needs execution, it requires a new threat-model entry and a dedicated sandbox review — it is not permitted by this document. |
| Traces to | SRS C-01 (never execute untrusted repository code — the project's hard rule), FR-16 (SBOM/OSV from lockfiles as data), FR-23/FR-24 (static reachability, no code executed); Architecture § scanner pipeline |
| Residual risk | **Low–Medium** — the "never execute" rule is simple and auditable; residual risk is a future feature or a library that silently executes code (e.g. a YAML loader that constructs objects — use safe loaders only). |

### 5.7 OSV / GitHub API Abuse (and abuse *of* RiskScope's API access)

| Field | Detail |
|---|---|
| STRIDE | Denial of Service / Information Disclosure / Repudiation |
| Description | Two directions. (a) *Abuse of the APIs by RiskScope's users:* a user triggers unbounded OSV/GitHub queries (e.g. scanning a repo with thousands of dependencies, or repeatedly re-scanning) and exhausts RiskScope's rate-limit quota or incurs cost, denying service to others. (b) *Abuse of RiskScope's stored tokens:* a stolen GitHub token is used directly against GitHub. (c) *Poisoned or stale API data:* a compromised or incorrect OSV/GitHub response causes false negatives or false positives. |
| Attack paths | (a) Dependency-count amplification (one scan → thousands of OSV queries); (b) re-scan loops; (c) token exfiltration via SSRF/log leakage (§5.1, §5.4); (d) cache poisoning if OSV responses are cached without validation. |
| L / I (pre-mitigation) | **Medium / Medium** — quota exhaustion is easy; token theft is high-impact but requires another vulnerability first. |
| Mitigations | **C-API-1** Cache OSV results per package+version with a defined TTL; de-duplicate queries within and across scans. **C-API-2** Per-user and global rate limits on scans and on outbound API calls; batch OSV queries where the API supports it. **C-API-3** GitHub tokens stored encrypted at rest, scoped to the minimum (read-only repo access where the SRS permits), never logged, never sent to the browser, and revocable; token use is audited. **C-API-4** Validate OSV/GitHub responses (schema, expected fields) before using them; treat a failed validation as "unknown", not as "no vulnerability". **C-API-5** Respect upstream rate-limit responses (back-off, queue) rather than retrying aggressively. |
| Traces to | SRS FR-03 (rate-limiting precedent), FR-16/FR-19 (OSV queries, engine failure labelled "partial" not silent zero), FR-31 (degraded indicator when OSV/GitHub unavailable), NFR-03 (tokens encrypted at rest), C-06; Architecture § integrations |
| Residual risk | **Low–Medium** — caching and limits bound cost and quota use; residual risk is a legitimate large scan that is slow, and stale cache entries that miss a newly published advisory until the TTL expires. |

### 5.8 IDOR / BOLA — Insecure Direct Object Reference / Broken Object-Level Authorisation

| Field | Detail |
|---|---|
| STRIDE | Information Disclosure / Tampering |
| Description | Scan, finding, report, and repository objects are addressed by IDs in URLs/APIs. If authorisation is checked only at login (or only on the list page) and not on each object access, one user can read, delete, or re-export another user's scans by guessing or enumerating IDs. |
| Attack paths | (a) Changing a scan ID in a URL/API call; (b) enumerating sequential IDs; (c) a shared PDF link that does not expire or is not bound to the owner; (d) an API that returns a finding by ID without an ownership check. |
| L / I (pre-mitigation) | **High / High** — the classic cause is a missing check on one endpoint; findings contain secrets (§5.4), so the impact is disclosure of another user's secrets. |
| Mitigations | **C-IDOR-1** Authorisation is checked on *every* object access (server-side, per request), not only at login or on list endpoints: the requesting user must own the scan/finding/report. **C-IDOR-2** Use unguessable identifiers (UUIDs) for scans/findings/reports; do not use sequential IDs for user-addressable objects. **C-IDOR-3** Shared/export links, if offered, are time-limited, single-purpose, revocable, and never the same as the internal object ID. **C-IDOR-4** Automated tests (in a later phase) must include a negative authorisation test for every object endpoint: user A must receive 403/404 for user B's object. |
| Traces to | SRS FR-41/FR-42 (RBAC: Admin/Analyst/Viewer, enforced on every API endpoint, 403 for unauthorised roles), FR-43 (deactivation revokes sessions), C-06 (no cross-user private-repo access); Architecture § API authorisation |
| Residual risk | **Low** — per-object checks plus unguessable IDs are well-understood controls; residual risk is a single missed endpoint, which is why C-IDOR-4 (a test per endpoint) is a requirement, not an aspiration. |

### 5.9 JWT / Session Attacks

| Field | Detail |
|---|---|
| STRIDE | Spoofing / Elevation of Privilege / Repudiation |
| Description | Session tokens or JWTs are stolen, forged, replayed, or never expire, giving an attacker another user's account. Includes weak signing, tokens in URLs/logs, missing expiry, no revocation on password change/logout, and session fixation. |
| Attack paths | (a) XSS stealing a token stored in `localStorage` (if tokens are stored there); (b) token leaked in a URL, referrer, or log; (c) `alg=none` or weak-secret JWT forgery; (d) a stolen token remaining valid indefinitely; (e) no logout/revocation, so a stolen token survives a password change. |
| L / I (pre-mitigation) | **Medium / High** — depends on storage and signing choices; the impact is full account takeover. |
| Mitigations | **C-JWT-1** Short-lived access tokens with refresh-token rotation; refresh tokens are stored server-side (or as HttpOnly, Secure, SameSite cookies) and are revocable. **C-JWT-2** Tokens are signed with a strong, server-side secret/key, with an explicit expected algorithm — never accept `alg=none`, never accept unsigned tokens. **C-JWT-3** Prefer HttpOnly, Secure, SameSite cookies for session tokens over `localStorage`; never put tokens in URLs. **C-JWT-4** Logout and password change revoke all sessions/tokens for that user; a server-side revocation/allow-list supports this. **C-JWT-5** Clock-skew, expiry, issuer, and audience are validated on every request; failed validation is logged. |
| Traces to | SRS FR-02 (Argon2id passwords), FR-05 (JWT 15 min proposed, rotating refresh tokens, HttpOnly/Secure/SameSite=Lax cookies, reuse invalidates family), FR-06 (sign-out revokes refresh token; view/revoke all sessions), FR-07 (password reset), NFR-01/NFR-02 (auth + transport security); Architecture § auth service |
| Residual risk | **Low–Medium** — standard controls close the known attacks; residual risk is token theft via XSS (which requires an XSS vulnerability elsewhere) and the operational cost of revocation state. |

### 5.10 PDF Generation

| Field | Detail |
|---|---|
| STRIDE | Information Disclosure / Tampering / Denial of Service |
| Description | PDF reports are generated from finding data that contains attacker-influenced content (file names, code snippets, package names, URLs). Risks: (a) secrets in the PDF (§5.4); (b) HTML/script injection if the PDF is generated from HTML (stored XSS in a browser-rendered PDF, or JavaScript embedded in the PDF); (c) SSRF via the PDF renderer fetching external resources (§5.1); (d) a malicious finding that crashes or hangs the renderer (DoS); (e) a PDF that misrepresents findings (tampering with the report's integrity). |
| Attack paths | (a) A file name containing HTML/JS that the PDF template renders unescaped; (b) an image/URL field in a finding that makes the renderer fetch an internal URL; (c) a very large finding set that makes PDF generation exhaust memory/time. |
| L / I (pre-mitigation) | **Medium / Medium** — injection into a PDF template is a common oversight; the impact is disclosure or misrepresentation rather than host compromise. |
| Mitigations | **C-PDF-1** Generate PDFs from a template with context-appropriate escaping; never interpolate untrusted strings into HTML/markup without escaping. **C-PDF-2** The renderer runs with network access disabled (or the same allow-list as §5.1) and with no access to local files except the template. **C-PDF-3** Apply the same secret redaction as §5.4 to PDF content; PDFs carry a handling notice and, where the SRS requires it, the generation event is logged. **C-PDF-4** Bound PDF generation (finding-count/page limits, timeouts, worker isolation) so one report cannot exhaust the service. **C-PDF-5** Do not embed executable JavaScript or external links derived from untrusted finding data in the PDF. |
| Traces to | SRS FR-37/FR-38 (PDF/JSON report contents), FR-39 (async report generation for >100 findings), FR-40 (90-day proposed retention), FR-44 (report downloads in audit log), C-05; Architecture § reporting service |
| Residual risk | **Low–Medium** — escaping + no-network rendering closes the main paths; residual risk is renderer-library vulnerabilities, which are covered by the supply-chain process (§5.11). |

### 5.11 Supply-Chain Attacks

| Field | Detail |
|---|---|
| STRIDE | Tampering / Elevation of Privilege / Repudiation |
| Description | RiskScope itself is built from third-party packages, scanner engines, and CI tooling. A compromised dependency, a typosquatted package, a malicious update, or a compromised build/CI step can inject code into RiskScope, its scanners, or its deployment — and, because RiskScope is a *security* tool, a compromised scanner can silently suppress findings (false negatives) as well as steal data. |
| Attack paths | (a) A dependency update that introduces malicious code; (b) a typosquatted or look-alike package name; (c) a compromised scanner binary/rule pack that hides a vulnerability class; (d) CI secrets exfiltrated by a malicious workflow step; (e) an unpinned dependency resolving to a different version at build time. |
| L / I (pre-mitigation) | **Medium / High** — supply-chain compromise is a realistic threat for any Node/Python project; for a scanner, the integrity impact is doubled (missed vulnerabilities). |
| Mitigations | **C-SUP-1** Pin all dependencies (lockfiles committed); updates are deliberate, reviewed, and tested — never floating. **C-SUP-2** Verify integrity (lockfile hashes / checksums) at install; fail the build on mismatch. **C-SUP-3** Minimise the dependency set; prefer well-maintained packages; review new dependencies before adding them. **C-SUP-4** Scanner engines and rule packs are pinned and version-recorded with each scan, so a result can be traced to the exact engine/rules that produced it. **C-SUP-5** CI runs with least-privilege tokens, no secrets in pull-request builds from forks, and pinned actions. **C-SUP-6** RiskScope scans its own dependencies (dogfooding) as part of its own development process, where the SRS permits. |
| Traces to | SRS C-09 (pinned technology stack: Semgrep, Gitleaks, OSV API, FastAPI, React), FR-19 (engine name/version recorded per scan), NFR-14 (maintainability, test coverage); Architecture § build & deployment |
| Residual risk | **Medium** — pinning and integrity checks prevent accidental drift, but a compromise of a *trusted, pinned* upstream package is still possible; detection then depends on monitoring and on the evaluation's false-negative checks. |

---

## 6. Attack Trees

Attack trees are read top-down: the root goal is achieved if any child
path succeeds (OR) unless marked AND. They are design aids, not proof that
a path is exploitable.

### 6.1 Tree 1 — Steal another user's secrets via RiskScope

```
Goal: Obtain secrets from another user's scanned code
├── OR ── 1. IDOR: request victim's scan/finding by ID (§5.8)
│         └── AND ── (a) endpoint lacks per-object check
│                    (b) ID is guessable or disclosed
├── OR ── 2. Read secrets from a shared PDF report (§5.4, §5.10)
│         └── AND ── (a) report contains full secret values
│                    (b) report link is shared / not expired
├── OR ── 3. Read secrets from logs (§5.4)
│         └── AND ── (a) secrets are logged in cleartext
│                    (b) attacker gains log access (T6 / log leak)
└── OR ── 4. Take over the victim's account (§5.9)
           └── OR ── stolen JWT/session token
                    └── forged JWT (weak signing / alg=none)
```

*Cheapest path for the attacker:* Tree 1, path 1 (IDOR) — one missing
authorisation check. That is why C-IDOR-1/C-IDOR-4 are mandatory.

### 6.2 Tree 2 — Escape the scanner and compromise the host

```
Goal: Execute code on the RiskScope host
├── OR ── 1. Malicious repo executes during analysis (§5.6)
│         └── OR ── postinstall / build hook runs
│                    ├── Git hook runs on clone
│                    └── reachability step imports app code
├── OR ── 2. Archive extraction writes outside the sandbox (§5.2)
│         └── AND ── (a) traversal payload in archive
│                    (b) extractor follows it
│                    (c) written file is executed or served
├── OR ── 3. Scanner/parser vulnerability (§5.5)
│         └── AND ── (a) crafted file triggers the bug
│                    (b) scanner runs with host privileges / shared FS
└── OR ── 4. SSRF to cloud metadata service (§5.1)
           └── AND ── (a) repo URL / redirect reaches 169.254.169.254
                     (b) stolen host credentials are usable
```

*Cheapest path for the attacker:* Tree 2, path 1 — it needs no
vulnerability, only a design decision to run install/build steps. That is
why C-MAL-1 ("never install, never run hooks") is a hard rule, not a
preference.

### 6.3 Tree 3 — Deny service / exhaust RiskScope's third-party quota

```
Goal: Make RiskScope unavailable or unusable
├── OR ── 1. Zip bomb / resource exhaustion (§5.3)
├── OR ── 2. OSV/GitHub quota exhaustion (§5.7)
│         └── OR ── dependency-count amplification
│                    └── repeated re-scans
└── OR ── 3. PDF-generation exhaustion (§5.10)
           └── very large finding set, no limits
```

*Cheapest path:* Tree 3, path 1 — a small crafted archive. Limits
(C-BOMB-1–C-BOMB-4) must be enforced before extraction, not after.

---

## 7. Risk Register

Ordered by residual risk (highest first). "Pre" = before mitigation;
"Residual" = after the mitigations in §5, assuming they are implemented
as specified. **No residual risk in this table is a measured result.**

| ID | Threat (§) | STRIDE | L (pre) | I (pre) | Key controls | Residual risk |
|---|---|---|---|---|---|---|
| R-01 | Scanner escape (§5.5) | E / T | Medium | Critical | C-ESC-1–C-ESC-5 | **Medium** |
| R-02 | Credential leakage in findings/logs (§5.4) | I | High | High | C-SEC-1–C-SEC-6 | **Medium** |
| R-03 | SSRF (§5.1) | S / I / E | High | High | C-SSRF-1–C-SSRF-5 | **Medium** |
| R-04 | Supply-chain compromise (§5.11) | T / E | Medium | High | C-SUP-1–C-SUP-6 | **Medium** |
| R-05 | Malicious repo code execution (§5.6) | E / T | High | High | C-MAL-1–C-MAL-4 | Low–Medium |
| R-06 | Zip-slip / path traversal (§5.2) | T / E | High | High | C-ZIP-1–C-ZIP-5 | Low–Medium |
| R-07 | Zip bombs (§5.3) | D | Medium | High | C-BOMB-1–C-BOMB-4 | Low–Medium |
| R-08 | OSV/GitHub API abuse (§5.7) | D / I | Medium | Medium | C-API-1–C-API-5 | Low–Medium |
| R-09 | JWT / session attacks (§5.9) | S / E | Medium | High | C-JWT-1–C-JWT-5 | Low–Medium |
| R-10 | PDF generation (§5.10) | I / T / D | Medium | Medium | C-PDF-1–C-PDF-5 | Low–Medium |
| R-11 | IDOR / BOLA (§5.8) | I / T | High | High | C-IDOR-1–C-IDOR-4 | **Low** |

**Reading the register.** No risk is reduced to zero. R-01 remains the
highest residual risk because sandboxing is defence in depth, not a
guarantee, and because a scanner escape would compromise the host. R-11
has the lowest residual risk because its controls are simple, well
understood, and directly testable (one negative test per endpoint).

---

## 8. Security Requirements Traceability

Each control in §5 traces to concrete SRS identifiers, verified against
`docs/SRS.md` (613 lines, as read 26 November 2026). Where the SRS marks
a value "proposed" (e.g. FR-10's 200 MB, FR-20's 30 minutes), the trace
says so; the value is a proposal to be confirmed, not a decided constant.

| Control family | SRS trace | Architecture trace |
|---|---|---|
| C-SSRF-1–C-SSRF-5 (SSRF) | C-03, FR-08, FR-09 | Network isolation; allow-listed egress |
| C-ZIP-1–C-ZIP-5 (zip-slip) | C-04, FR-10 | Sandbox / extractor |
| C-BOMB-1–C-BOMB-4 (zip bombs) | C-04, FR-10, FR-14, FR-20, NFR-05, NFR-07 | Job queue / sandbox limits |
| C-SEC-1–C-SEC-6 (secrets) | C-05, C-07, NFR-03, FR-17, FR-35, FR-40 | Data store; reporting |
| C-ESC-1–C-ESC-5 (scanner escape) | C-02, FR-20 | Sandbox design |
| C-MAL-1–C-MAL-4 (malicious repos) | C-01, FR-16, FR-23, FR-24 | Scanner pipeline |
| C-API-1–C-API-5 (API abuse) | FR-03, FR-16, FR-19, FR-31, NFR-03, C-06 | Integrations (OSV, GitHub) |
| C-IDOR-1–C-IDOR-4 (IDOR/BOLA) | FR-41, FR-42, FR-43, C-06 | API authorisation |
| C-JWT-1–C-JWT-5 (JWT/session) | FR-02, FR-05, FR-06, FR-07, NFR-01, NFR-02 | Auth service |
| C-PDF-1–C-PDF-5 (PDF) | FR-37, FR-38, FR-39, FR-40, FR-44, C-05 | Reporting service |
| C-SUP-1–C-SUP-6 (supply-chain) | C-09, FR-19, NFR-14 | Build & deployment |
| Correlation / scoring integrity (AS-7) | FR-21, FR-22, FR-26, FR-27, FR-28 | Scoring / correlation service |

Note on naming: the SRS also uses a `C-NN` identifier scheme for its own
constraints (C-01–C-10). The `C-SSRF-1`-style identifiers in this document
are *threat-model* control IDs, not SRS constraint IDs; the §8 table maps
between the two schemes so there is no ambiguity.

**Decision log (no placeholders — every open point names a decision, an owner, and a date):**

| Decision | Owner | Date / status |
|---|---|---|
| Likelihood/impact ratings are qualitative Phase 0 judgements; they will be revisited after evaluation, not treated as measured data. | Abhay Kumar | 26 Nov 2026 — decided |
| The sandbox technology is not yet chosen; the threat model requires per-scan isolation, no egress except the allow-list, and no credentials in the sandbox, whichever technology is selected. | Abhay Kumar | 26 Nov 2026 — decided; technology choice deferred to the implementation phase, with this document as the constraint |
| PDF reports will carry redacted secrets only (C-SEC-1 / C-PDF-3); no "show full secret in PDF" option will be offered. | Abhay Kumar | 26 Nov 2026 — decided |
| Any future feature that executes scanned code requires a new threat-model entry and review before it is built (C-MAL-4). | Abhay Kumar | 26 Nov 2026 — decided |

---

## 9. What This Document Does Not Claim

- No control in §5 has been implemented or tested at Phase 0.
- No scan, penetration test, or security assessment has been run.
- Likelihood/impact ratings are judgements, not measurements.
- The absence of a threat from this document does not mean it does not
  exist; the register will be updated when the design changes or when
  evaluation findings (see [Evaluation Plan](../research/EVALUATION_PLAN.md))
  reveal new issues.

## 10. Review Checklist (for the next phase)

1. Re-confirm the §8 traces if `docs/SRS.md` changes (they were verified against the SRS as read 26 November 2026; SRS "proposed" values such as FR-10's 200 MB and FR-20's 30 minutes must be re-checked when those proposals are decided).
2. Revisit R-01 (scanner escape) once the sandbox technology is chosen.
3. Add a per-endpoint authorisation test list for C-IDOR-4 when the API is specified.
4. Record the numeric resource limits (C-BOMB-1) as configuration, with the
   rationale for each value.
5. Re-run this threat model after any change to: outbound hosts, archive
   handling, execution of scanned code, PDF rendering, or token storage.
