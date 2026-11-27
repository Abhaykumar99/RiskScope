# vuln-app — frozen ground-truth labels (Phase 2 fixtures / Phase 6 SEED-B)

Seeded items (each must be found by the named engine):

| # | Item | Location | Engine | Expected finding |
|---|---|---|---|---|
| 1 | lodash 4.17.20 | package.json / package-lock.json | OSV | Live OSV data 2026-11-26 lists 4 advisories (CVE-2020-28500 ReDoS, CVE-2021-23337 command injection, CVE-2025-13465 prototype pollution, CVE-2026-4800 code injection). NOTE: CVE-2020-8203 (the SRS §3.5 worked example) is NOT returned by OSV for lodash 4.17.20 in the live data — it may have been superseded/withdrawn in GHSA data; the SRS example is a worked arithmetic example, not a live-data claim. |
| 2 | minimist 1.2.5 | package.json / package-lock.json | OSV | CVE-2021-44906 (prototype pollution), fixed in 1.2.6 |
| 3 | `eval(req.query.q)` | src/index.js | Semgrep | riskscope.eval |
| 4 | `innerHTML = req.query.name` | src/index.js | Semgrep | riskscope.xss-innerhtml |
| 5 | `crypto.createHash("md5")` | src/index.js | Semgrep | riskscope.weak-crypto |
| 6 | `exec("ls " + req.query.dir)` | src/index.js | Semgrep | riskscope.command-injection |
| 7 | Fake Slack bot token + fake RSA private key | .env | Gitleaks | slack-bot-token + private-key (both synthetic/fabricated strings — NOT real credentials; the documented AWS example key AKIAIOSFODNN7EXAMPLE is allowlisted by Gitleaks and is NOT flagged, so it is not used) |
| 8 | `postinstall` script | package.json | config | config/install-scripts |
| 9 | `FROM node:latest` + `USER root` | Dockerfile | config | config/docker-latest, config/docker-root |
| 10 | `npm install --force` in CI | .github/workflows/ci.yml | config | config/ci-force-install |

Reachability labels: lodash + minimist are imported by src/index.js → `reachable`. mocha 10.7.0 is a devDependency never imported → `unreachable` (Phase 3). NOTE: src/utils.js also imports lodash, but nothing imports utils.js, so utils.js itself is NOT reachable from an entry point — lodash stays reachable via src/index.js. express 4.19.2 may also carry an OSV advisory
(CVE-2024-43796, fixed in 4.20.0) — tests assert the labelled items are
present, not an exact total, so OSV data drift does not break them.
