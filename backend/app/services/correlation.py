"""Evidence correlation (SRS FR-21, FR-22) + reachability persistence
(FR-23, FR-24, FR-25).

Correlation (conservative merge rules — see ROADMAP §6.3):
- Same location + same rule: already deduped at persist time by
  fingerprint (scanners.py), so nothing to do here.
- Same file + line, different SAST rules (e.g. a vendored rule and a
  registry rule firing on the same sink): merged into ONE finding
  carrying the combined evidence. The survivor is the highest-severity
  finding (ties: the vendored ``riskscope.*`` rule wins, then the
  earliest created). Merged-away findings are deleted after their
  evidence rows are re-pointed at the survivor; a ``correlation``
  evidence row records what was merged.
- Same package + vulnerability across engines: OSV is the only engine
  that reports package vulnerabilities, so no cross-engine merge
  applies today; the rule is implemented as a no-op guard for a future
  engine (documented, not faked).

Reachability persistence: for every finding, compute its label + chain
with :class:`ReachabilityGraph` and store a ``reachability`` row. The
SRS label (``reachable`` / ``possibly-reachable`` / ``unreachable``) is
stored as JSON in ``analysis_detail``; ``reachability_status`` maps
``possibly-reachable`` -> ``unknown`` because the column's check
constraint does not allow the SRS label (documented divergence).
"""

from __future__ import annotations

import json
import logging
from pathlib import Path

from sqlalchemy.orm import Session

from app.models.findings import Dependency, Evidence, Finding, Reachability
from app.models.repos import Repository, Scan
from app.services.archive import find_package_json
from app.services.reachability import ReachabilityGraph

logger = logging.getLogger(__name__)

_DB_STATUS = {"reachable": "reachable", "possibly-reachable": "unknown",
              "unreachable": "unreachable"}
_SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}


def correlate_scan(db: Session, scan: Scan) -> dict:
    """Merge duplicate SAST findings in one scan. Returns counts."""
    findings = (db.query(Finding).filter(Finding.scan_id == scan.id,
                                         Finding.category == "sast")
                .order_by(Finding.created_at).all())
    groups: dict[tuple[str | None, int | None], list[Finding]] = {}
    for f in findings:
        if f.file_path and f.line_start is not None:
            groups.setdefault((f.file_path, f.line_start), []).append(f)
    merged = 0
    for key, group in groups.items():
        if len(group) < 2:
            continue
        # Survivor: highest severity; ties -> vendored rule wins, then first.
        def _rank(f: Finding) -> tuple[int, int]:
            return (_SEVERITY_RANK.get(f.severity, 0),
                    1 if f.rule_id.startswith("riskscope.") else 0)
        survivor = max(group, key=_rank)
        others = [f for f in group if f.id != survivor.id]
        merged_rule_ids = sorted({f.rule_id for f in group})
        for other in others:
            db.query(Evidence).filter(Evidence.finding_id == other.id).update(
                {"finding_id": survivor.id}, synchronize_session=False)
            db.query(Reachability).filter(Reachability.finding_id == other.id).delete(
                synchronize_session=False)
            db.query(Finding).filter(Finding.id == other.id).delete(
                synchronize_session=False)
            merged += 1
        db.add(Evidence(
            finding_id=survivor.id, evidence_type="correlation",
            scanner=survivor.scanner, file_path=survivor.file_path,
            line_start=survivor.line_start, line_end=survivor.line_end,
            snippet=None,
            raw_output={"merged_rule_ids": merged_rule_ids,
                        "merged_from_findings": len(others),
                        "reason": "Same file and line, different SAST rules — one underlying issue (FR-21)"},
        ))
    db.flush()
    return {"merged_findings": merged, "groups": len([g for g in groups.values() if len(g) > 1])}


def analyse_reachability(db: Session, scan: Scan, code_root: Path,
                         package_subdir: str | None = None) -> dict:
    """Compute + store reachability for every finding and dependency of a
    scan. ``code_root`` is the extracted repository (the workspace is
    still present when the pipeline calls this)."""
    repo = db.query(Repository).filter(Repository.id == scan.repository_id).first()
    effective_subdir = package_subdir if package_subdir is not None else (repo.package_subdir if repo else None)
    graph = ReachabilityGraph(code_root, effective_subdir)
    # Dev-dependency names (from package.json) so dev-only packages are
    # labelled unreachable rather than possibly-reachable (transitive).
    dev_names: set[str] = set()
    try:
        pkg_root = code_root / effective_subdir if effective_subdir else code_root
        pkg_data = json.loads((pkg_root / "package.json").read_text())
        dev_names = set((pkg_data.get("devDependencies") or {}).keys())
    except (json.JSONDecodeError, OSError, AttributeError):
        dev_names = set()
    deps = db.query(Dependency).filter(Dependency.scan_id == scan.id).all()
    any_direct_reachable = False
    dep_labels: dict[str, str] = {}
    for dep in deps:
        label, chain, reason = graph.package_reachability(
            dep.name, is_direct=dep.is_direct, any_direct_reachable=False,
            is_dev=dep.name in dev_names)
        dep_labels[dep.name] = label
        if dep.is_direct and label == "reachable":
            any_direct_reachable = True
    # Second pass so transitive deps can use the direct-reachable signal.
    counts = {"reachable": 0, "possibly-reachable": 0, "unreachable": 0}
    for dep in deps:
        label, chain, reason = graph.package_reachability(
            dep.name, is_direct=dep.is_direct,
            any_direct_reachable=any_direct_reachable,
            is_dev=dep.name in dev_names)
        dep_labels[dep.name] = label
        counts[label] += 1
        db.add(Reachability(
            finding_id=None, dependency_id=dep.id,
            reachability_status=_DB_STATUS[label],
            analysis_detail=json.dumps({"label": label, "chain": chain, "reason": reason})))
    findings = db.query(Finding).filter(Finding.scan_id == scan.id).all()
    for finding in findings:
        if finding.scanner == "osv":
            # Dependency label from the package row, if one exists.
            pkg = None
            for ev in db.query(Evidence).filter(Evidence.finding_id == finding.id).all():
                raw = ev.raw_output or {}
                if isinstance(raw, dict) and isinstance(raw.get("package"), dict):
                    pkg = raw["package"].get("name")
                    break
            label = dep_labels.get(pkg, "possibly-reachable") if pkg else "possibly-reachable"
            chain: list[str] = []
            reason = (f"Dependency '{pkg}' reachability: {label}"
                      if pkg else "No package recorded for this finding")
            if label == "reachable":
                # Recompute the chain for the record.
                _l, chain, reason = graph.package_reachability(
                    pkg, is_direct=True, any_direct_reachable=any_direct_reachable,
                    is_dev=pkg in dev_names)
        else:
            label, chain, reason = graph.file_reachability(finding.file_path)
        counts[label] = counts.get(label, 0) + 1
        db.add(Reachability(
            finding_id=finding.id, dependency_id=None,
            reachability_status=_DB_STATUS[label],
            analysis_detail=json.dumps({"label": label, "chain": chain, "reason": reason})))
    db.flush()
    return counts
