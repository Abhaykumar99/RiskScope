# Phase 6 run log — 2026-11-27

Environment: {"date_utc": "2026-11-26", "date_ist": "2026-11-26 21:33 UTC", "machine": "Linux 7.0.0-44-generic x86_64", "python": "3.12.3", "node": "v24.22.1", "semgrep": "1.187.0", "gitleaks": "8.24.3"}

Full pipeline (BL-5), 3 runs per repo:
- vuln-app: run1 ScanStatusEnum.completed 12.2s 18 findings; run2 ScanStatusEnum.completed 8.63s 18 findings; run3 ScanStatusEnum.completed 9.04s 18 findings
- clean-app: run1 ScanStatusEnum.completed 7.14s 0 findings; run2 ScanStatusEnum.completed 7.57s 0 findings; run3 ScanStatusEnum.completed 7.23s 0 findings
- node-app: run1 ScanStatusEnum.completed 7.81s 1 findings; run2 ScanStatusEnum.completed 7.77s 1 findings; run3 ScanStatusEnum.completed 7.66s 1 findings

Baselines (median of 3 runs):
- vuln-app: semgrep 6.29s [7, 7, 7]; gitleaks 0.99s [2, 2, 2]; osv 1.59s [6, 6, 6]; config 0.0s [5, 5, 5]
- clean-app: semgrep 6.27s [0, 0, 0]; gitleaks 1.0s [0, 0, 0]; osv 0.48s [0, 0, 0]; config 0.0s [0, 0, 0]
- node-app: semgrep 6.02s [0, 0, 0]; gitleaks 1.04s [0, 0, 0]; osv 0.7s [1, 1, 1]; config 0.0s [0, 0, 0]

Ablations (finding counts):
- vuln-app: AB-0 20; AB-1 20; AB-2 18; AB-3 18
- clean-app: AB-0 0; AB-1 0; AB-2 0; AB-3 0
- node-app: AB-0 1; AB-1 1; AB-2 1; AB-3 1

## Post-run notes (same night, 2026-11-27 ~03:00-03:15 IST)

- Dump repair: `repair_dump.py` re-dumped the 21 DB-derived scan files
  (9 full + 12 ablation) from the already-run scans to add OSV
  package/advisory fields the first dumps omitted (Finding rows do not
  carry them; they live in evidence raw_output). No scan was re-run.
- Sanity check: AB-0 agrees with BL-4 as a finding multiset + severity
  sequence (exact tie order differs for the two equal-severity Gitleaks
  findings; Gitleaks report order varies run to run).
- Sensitivity: BL-4 NDCG@10 is 0.9540 if the two correlation-merged
  registry findings are counted reachable (their file src/index.js is
  reachable), still below VulnScope 0.9663.
- Test suites re-run at the end: backend 82 passed (229.97 s),
  frontend 37 passed (4 files). No product code changed.
- OSV snapshot date: 2026-11-26 UTC / 2026-11-27 IST. Live triples agree
  with LABELS.md (5 expected) + express CVE-2024-43796.
- Postgres 16.15 was reinstalled/started by this run (VM replacement
  had wiped it); Redis not installed — not needed (pipeline driven
  directly via run_scan_pipeline; no API server / Celery worker).
