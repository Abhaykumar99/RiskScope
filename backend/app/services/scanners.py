"""Common scanner types + persistence (Phase 2, SRS FR-15–FR-19).

Every engine produces ``RawFinding`` objects in ONE schema; the pipeline
persists them into ``findings`` / ``evidences`` / ``dependencies`` /
``secrets`` (DATABASE.md §3.6–§3.12). No scanner ever writes a full secret
value anywhere: secret previews are truncated to the first 4 characters
(SRS C-05) at capture time, in the normaliser — not later.
"""

from __future__ import annotations

import hashlib
import logging
import uuid
from dataclasses import dataclass, field

from sqlalchemy.orm import Session

from app.models.findings import Dependency, Evidence, Finding, Secret

logger = logging.getLogger(__name__)

SCANNER_VERSIONS_KEY = "scanner_versions"

# Finding.scanner has a DB check constraint: ('semgrep', 'gitleaks', 'osv').
# Config-analysis findings (SRS FR-18) have no dedicated scanner value, so
# they are stored under 'semgrep' with a rule_id of the form
# 'config/<check>' and category 'config'. This is documented in
# docs/PHASE2_REPORT.md; the rule_id makes the origin unambiguous.
CONFIG_SCANNER = "semgrep"


@dataclass
class RawFinding:
    """One normalised finding from any engine."""

    scanner: str  # 'semgrep' | 'gitleaks' | 'osv'
    rule_id: str
    title: str
    description: str
    severity: str  # critical | high | medium | low | info
    category: str  # e.g. 'sast', 'secret', 'dependency', 'config'
    file_path: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    # Evidence rows attached to this finding.
    evidence_type: str = "sast"
    snippet: str | None = None
    raw_output: dict | None = None
    # Dependency context (OSV findings).
    package_name: str | None = None
    package_version: str | None = None
    fixed_version: str | None = None
    vuln_id: str | None = None  # CVE / OSV / GHSA id
    cvss: float | None = None
    cwe: str | None = None
    # Secret context (Gitleaks findings).
    secret_type: str | None = None
    secret_preview: str | None = None  # first 4 chars ONLY, never the value
    # Extra structured data kept on the finding for Phase 3 (reachability
    # inputs, exploitability signals) — stored in evidence raw_output.
    extra: dict = field(default_factory=dict)

    def fingerprint(self, scan_id: uuid.UUID) -> str:
        """Stable dedup key within a scan (FR-22): same rule + location,
        or same package + vulnerability, collapses to one finding."""
        parts = [str(scan_id), self.scanner, self.rule_id]
        if self.package_name:
            parts += [self.package_name, self.package_version or "", self.vuln_id or ""]
        else:
            parts += [self.file_path or "", str(self.line_start or "")]
        return hashlib.sha256("|".join(parts).encode()).hexdigest()


@dataclass
class ScannerResult:
    """Outcome of one engine run (FR-19)."""

    engine: str
    version: str
    status: str  # 'completed' | 'failed' | 'timed_out' | 'unavailable'
    findings: list[RawFinding] = field(default_factory=list)
    error: str | None = None
    duration_seconds: float = 0.0
    # Human-readable note recorded with the scan (e.g. which ruleset ran).
    notes: str | None = None
    # SBOM rows produced by the OSV worker (name, version, is_direct, manifest).
    dependencies: list[dict] = field(default_factory=list)


def redact_secret_preview(value: str | None) -> str | None:
    """C-05: keep at most the first 4 characters of a detected secret."""
    if not value:
        return None
    return value[:4] + "***" if len(value) > 4 else value + "***"


def cvss_to_severity(cvss: float | None) -> str:
    if cvss is None:
        return "medium"
    if cvss >= 9.0:
        return "critical"
    if cvss >= 7.0:
        return "high"
    if cvss >= 4.0:
        return "medium"
    if cvss > 0:
        return "low"
    return "info"


def semgrep_severity_to_band(semgrep_severity: str | None, rule_severity: str | None = None) -> str:
    """Semgrep severities are ERROR / WARNING / INFO. A vendored rule may
    carry an explicit band in its metadata, which wins."""
    if rule_severity in ("critical", "high", "medium", "low", "info"):
        return rule_severity
    return {"ERROR": "high", "WARNING": "medium", "INFO": "low"}.get(
        (semgrep_severity or "").upper(), "medium")


def persist_findings(db: Session, *, scan_id: uuid.UUID, repository_id: uuid.UUID,
                     organization_id: uuid.UUID,
                     findings: list[RawFinding]) -> list[Finding]:
    """Persist normalised findings with dedup (FR-22) + evidence rows.

    Returns the Finding rows created or merged. A duplicate (same
    fingerprint) merges its evidence into the existing finding instead of
    creating a second row.
    """
    created: list[Finding] = []
    seen: dict[str, Finding] = {}
    for raw in findings:
        fp = raw.fingerprint(scan_id)
        finding = seen.get(fp)
        if finding is None:
            finding = db.query(Finding).filter(Finding.fingerprint == fp).first()
        if finding is None:
            finding = Finding(
                scan_id=scan_id, repository_id=repository_id,
                organization_id=organization_id, scanner=raw.scanner,
                rule_id=raw.rule_id, title=raw.title[:500],
                description=raw.description, severity=raw.severity,
                status="open", category=raw.category,
                file_path=raw.file_path, line_start=raw.line_start,
                line_end=raw.line_end, fingerprint=fp,
            )
            db.add(finding)
            db.flush()
            seen[fp] = finding
            created.append(finding)
        db.add(Evidence(
            finding_id=finding.id, evidence_type=raw.evidence_type,
            scanner=raw.scanner, file_path=raw.file_path,
            line_start=raw.line_start, line_end=raw.line_end,
            snippet=raw.snippet, raw_output=raw.raw_output,
        ))
        if raw.secret_type:
            db.add(Secret(
                finding_id=finding.id, scan_id=scan_id,
                secret_type=raw.secret_type, fingerprint=fp,
                is_revoked=False, status="open",
            ))
    db.flush()
    return created


def persist_dependencies(db: Session, *, scan_id: uuid.UUID, repository_id: uuid.UUID,
                         dependencies: list[dict]) -> int:
    """Persist the SBOM (FR-16). Returns the row count written."""
    seen: set[tuple[str, str]] = set()
    count = 0
    for dep in dependencies:
        key = (dep["name"], dep["version"])
        if key in seen:
            continue
        seen.add(key)
        db.add(Dependency(
            repository_id=repository_id, scan_id=scan_id, ecosystem="npm",
            name=dep["name"], version=dep["version"],
            manifest_path=dep.get("manifest_path", "package.json"),
            is_direct=bool(dep.get("is_direct", True)),
        ))
        count += 1
    db.flush()
    return count
