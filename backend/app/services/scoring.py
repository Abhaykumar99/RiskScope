"""Transparent risk scoring (SRS §3.5, FR-26–FR-30).

Formula (v1.0, weights sum to 1.00; every input on a 0–10 scale):

    Risk = 0.35*Severity + 0.20*Reachability + 0.15*Exploitability
         + 0.15*Exposure + 0.15*Confidence

Each input's derivation is documented next to its function so a user can
recompute any score by hand from the finding's displayed inputs. The
breakdown (all five inputs + sources + formula version) is stored in
``risk_scores.breakdown`` and served by the API.

Worked example (SRS §3.5 — must recompute to 7.74):
lodash 4.17.20, CVE-2020-8203, CVSS 7.4, imported by src/utils.js,
production dependency, no known public exploit, single engine (OSV).
7.4*0.35=2.59; 10*0.20=2.00; 4*0.15=0.60; 10*0.15=1.50; 7*0.15=1.05
=> 7.74 -> High.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass

from sqlalchemy.orm import Session

from app.models.findings import Dependency, Evidence, Finding, Reachability, RiskScore
from app.models.repos import Scan
from app.services.reachability import ReachabilityGraph

logger = logging.getLogger(__name__)

FORMULA_VERSION = "1.0"
WEIGHTS = {"severity": 0.35, "reachability": 0.20, "exploitability": 0.15,
           "exposure": 0.15, "confidence": 0.15}

REACHABILITY_SCORES = {"reachable": 10.0, "possibly-reachable": 5.0, "unreachable": 1.0}
SEVERITY_BAND_TO_INPUT = {"critical": 9.0, "high": 7.5, "medium": 5.0,
                          "low": 2.5, "info": 1.0}


@dataclass
class ScoreInputs:
    severity: float
    reachability: float
    exploitability: float
    exposure: float
    confidence: float
    sources: dict


def risk_band(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "none"


def compute_risk(inputs: ScoreInputs) -> tuple[float, str]:
    """Pure scoring function — unit-tested against hand-computed cases."""
    score = round(
        WEIGHTS["severity"] * inputs.severity
        + WEIGHTS["reachability"] * inputs.reachability
        + WEIGHTS["exploitability"] * inputs.exploitability
        + WEIGHTS["exposure"] * inputs.exposure
        + WEIGHTS["confidence"] * inputs.confidence, 2)
    return score, risk_band(score)


def worked_example_inputs() -> ScoreInputs:
    """The SRS §3.5 worked example, as ScoreInputs (must score 7.74)."""
    return ScoreInputs(
        severity=7.4, reachability=10.0, exploitability=4.0,
        exposure=10.0, confidence=7.0,
        sources={"severity": "CVSS 7.4 (CVE-2020-8203)",
                 "reachability": "reachable — imported by src/utils.js",
                 "exploitability": "4 — no known public exploit; authentication/precondition required",
                 "exposure": "10 — production dependency",
                 "confidence": "7 — one engine (OSV) with a high-precision rule"})


def _exploitability_input(finding: Finding, evidences: list[Evidence]) -> tuple[float, str]:
    """SRS §3.5 exploitability scale."""
    for ev in evidences:
        raw = ev.raw_output or {}
        vuln = raw.get("vuln") if isinstance(raw, dict) else None
        if isinstance(vuln, dict):
            refs = vuln.get("references") or []
            if any(r.get("type") == "EXPLOIT" for r in refs):
                return 10.0, "Public exploit referenced in the advisory"
    if finding.scanner == "osv":
        # CVSS attack-vector network + no privileges -> remotely triggerable.
        for ev in evidences:
            raw = ev.raw_output or {}
            vuln = raw.get("vuln") if isinstance(raw, dict) else None
            if isinstance(vuln, dict):
                for sev in vuln.get("severity") or []:
                    vector = str(sev.get("score") or "")
                    if vector.startswith("CVSS:3") and "AV:N" in vector and "PR:N" in vector:
                        return 7.0, "Remotely triggerable, no authentication (CVSS AV:N/PR:N)"
        return 4.0, "No known public exploit; authentication or a precondition is required"
    if finding.scanner == "gitleaks":
        return 7.0, "A leaked credential is usable remotely once disclosed"
    if finding.rule_id.startswith("riskscope.eval") or "xss" in finding.rule_id \
            or "command-injection" in finding.rule_id:
        return 7.0, "Web sink reachable with attacker-controlled input (no authentication assumed)"
    if finding.category == "config":
        return 4.0, "Configuration weakness; exploitation needs a precondition"
    return 4.0, "No public exploit known; a specific precondition is required"


def _exposure_input(finding: Finding, evidences: list[Evidence],
                    reach_label: str, dep: Dependency | None) -> tuple[float, str]:
    if finding.scanner == "osv" and dep is not None:
        if dep.is_direct:
            return 10.0, "Production dependency (direct)"
        return 7.0, "Production dependency (transitive)"
    if finding.scanner == "gitleaks":
        return 10.0, "Secret committed to the repository — exposed to everyone with access"
    if finding.category == "config":
        return 7.0, "Production configuration"
    if reach_label == "reachable":
        return 7.0, "Production code, reachable from an entry point"
    return 4.0, "Not directly exposed (build/dev path or unreachable code)"


def _confidence_input(finding: Finding, evidences: list[Evidence]) -> tuple[float, str]:
    scanners = {ev.scanner for ev in evidences}
    if len(scanners) >= 2:
        return 10.0, f"Two or more engines corroborate ({', '.join(sorted(scanners))})"
    if finding.scanner == "osv":
        return 7.0, "One engine (OSV) with an advisory-backed rule"
    if finding.scanner == "gitleaks":
        return 7.0, "One engine (Gitleaks) with a high-precision rule"
    if finding.scanner == "semgrep":
        if finding.category == "config":
            return 4.0, "One engine (config check) with a medium-precision heuristic rule"
        return 7.0, "One engine (Semgrep) with a high-precision rule"
    return 4.0, "One engine with a medium-precision rule"


def _finding_evidences(db: Session, finding: Finding) -> list[Evidence]:
    return db.query(Evidence).filter(Evidence.finding_id == finding.id).all()


def _reachability_for_finding(db: Session, finding: Finding) -> tuple[str, list[str], str]:
    row = db.query(Reachability).filter(Reachability.finding_id == finding.id).first()
    if row is None:
        return "possibly-reachable", [], "No reachability analysis recorded"
    import json
    try:
        detail = json.loads(row.analysis_detail or "{}")
        return (detail.get("label", "possibly-reachable"),
                detail.get("chain", []), detail.get("reason", ""))
    except (json.JSONDecodeError, AttributeError):
        return "possibly-reachable", [], "Unparseable reachability detail"


def score_scan(db: Session, scan: Scan) -> int:
    """Score every finding of a scan (called by the pipeline after
    correlation). Returns the number of RiskScore rows written."""
    findings = db.query(Finding).filter(Finding.scan_id == scan.id).all()
    count = 0
    for finding in findings:
        evidences = _finding_evidences(db, finding)
        label, chain, reason = _reachability_for_finding(db, finding)
        reach_value = REACHABILITY_SCORES.get(label, 5.0)
        dep = None
        if finding.scanner == "osv":
            # Match the dependency row for this finding's package, if any.
            for ev in evidences:
                raw = ev.raw_output or {}
                pkg = raw.get("package") if isinstance(raw, dict) else None
                if isinstance(pkg, dict):
                    dep = db.query(Dependency).filter(
                        Dependency.scan_id == scan.id,
                        Dependency.name == pkg.get("name"),
                        Dependency.version == pkg.get("version")).first()
                    break
        severity, sev_src = _severity_from_evidences(finding, evidences)
        exploit, expl_src = _exploitability_input(finding, evidences)
        exposure, expo_src = _exposure_input(finding, evidences, label, dep)
        confidence, conf_src = _confidence_input(finding, evidences)
        inputs = ScoreInputs(
            severity=severity, reachability=reach_value,
            exploitability=exploit, exposure=exposure, confidence=confidence,
            sources={"severity": sev_src,
                     "reachability": f"{reach_value} — {label}: {reason}",
                     "exploitability": expl_src, "exposure": expo_src,
                     "confidence": conf_src})
        score, band = compute_risk(inputs)
        breakdown = {
            "formula_version": FORMULA_VERSION,
            "formula": "0.35*Severity + 0.20*Reachability + 0.15*Exploitability + 0.15*Exposure + 0.15*Confidence",
            "weights": WEIGHTS,
            "inputs": {"severity": severity, "reachability": reach_value,
                       "exploitability": exploit, "exposure": exposure,
                       "confidence": confidence},
            "sources": inputs.sources,
            "reachability_label": label,
            "reachability_chain": chain,
            "computation": (f"{severity}*0.35 + {reach_value}*0.20 + {exploit}*0.15 "
                            f"+ {exposure}*0.15 + {confidence}*0.15 = {score}"),
        }
        existing = db.query(RiskScore).filter(RiskScore.finding_id == finding.id).first()
        if existing is None:
            db.add(RiskScore(
                finding_id=finding.id, base_score=severity,
                exploitability_score=exploit, reachability_factor=reach_value / 10.0,
                final_score=score, risk_band=band, breakdown=breakdown))
        else:
            existing.base_score = severity
            existing.exploitability_score = exploit
            existing.reachability_factor = reach_value / 10.0
            existing.final_score = score
            existing.risk_band = band
            existing.breakdown = breakdown
        count += 1
    db.flush()
    return count


def _severity_from_evidences(finding: Finding, evidences: list[Evidence]) -> tuple[float, str]:
    """Severity input from the finding's evidence (CVSS where present)."""
    for ev in evidences:
        raw = ev.raw_output or {}
        vuln = raw.get("vuln") if isinstance(raw, dict) else None
        if isinstance(vuln, dict):
            for sev in vuln.get("severity") or []:
                if sev.get("type") == "CVSS_V3":
                    try:
                        return float(sev.get("score")), f"CVSS {float(sev.get('score'))} (OSV advisory)"
                    except (TypeError, ValueError):
                        from app.services.osv_scanner import cvss_v3_score
                        computed = cvss_v3_score(str(sev.get("score")))
                        if computed is not None:
                            return computed, f"CVSS {computed} computed from vector (OSV advisory)"
            db_specific = vuln.get("database_specific") or {}
            textual = str(db_specific.get("severity") or "").upper()
            mapped = {"CRITICAL": 9.0, "HIGH": 7.5, "MODERATE": 5.0, "LOW": 2.5}
            if textual in mapped:
                return mapped[textual], f"GHSA severity {textual} mapped to {mapped[textual]} (OSV advisory)"
    band_value = SEVERITY_BAND_TO_INPUT.get(finding.severity, 5.0)
    return band_value, (f"No CVE/CVSS; mapped from rule severity "
                        f"'{finding.severity}' ({finding.severity}={band_value})")
