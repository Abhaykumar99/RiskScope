"""Fix guidance derived from a finding's own data (SRS FR-33).

Used by the finding-detail API and by the PDF report, so both show the
same guidance. Fixed versions come from the OSV evidence only — a
version number is never invented.
"""

from __future__ import annotations


def fix_guidance(finding: dict) -> str:
    for ev in finding.get("evidences") or []:
        raw = ev.get("raw_output") or {}
        vuln = raw.get("vuln") if isinstance(raw, dict) else None
        pkg = raw.get("package") if isinstance(raw, dict) else None
        if isinstance(vuln, dict) and isinstance(pkg, dict):
            fixed = None
            for affected in vuln.get("affected", []) or []:
                for rng in affected.get("ranges", []) or []:
                    for event in rng.get("events", []) or []:
                        if "fixed" in event:
                            fixed = event["fixed"]
            if fixed:
                return f"Upgrade {pkg.get('name')} from {pkg.get('version')} to {fixed} or later."
            return (f"No fixed version published yet for {pkg.get('name')} "
                    f"{pkg.get('version')}; monitor the advisory and consider removing or replacing the dependency.")
    if finding.get("scanner") == "gitleaks":
        return ("Revoke/rotate the leaked credential immediately, remove it from "
                "the repository history, and move secrets to environment variables or a secret manager.")
    if finding.get("category") == "config":
        return "Fix the flagged configuration (pin the version, drop the dangerous flag, use a non-root user, or remove the committed secret file)."
    if finding.get("scanner") == "semgrep":
        return ("Review the flagged code path, validate/sanitise untrusted input before it "
                "reaches the sink, and re-scan after the fix.")
    return ""
