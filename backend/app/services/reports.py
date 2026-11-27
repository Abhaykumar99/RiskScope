"""Report generation (SRS FR-37, FR-38, FR-40).

PDF and JSON reports are generated from THE SAME data the API serves:
the findings list, risk breakdowns, and reachability chains come from
the same queries/serialisers as ``GET /scans/{id}/findings`` and
``GET /findings/{id}`` — so the exports can never diverge from the UI
(ROADMAP §7.5).

PDF uses reportlab (pinned 5.1.2). Generation is synchronous in this
version: FR-39 (async queued generation for >100 findings) is NOT
implemented — recorded in docs/PHASE4_REPORT.md, not faked. Reports are
retained under DATA_DIR/reports/ until the nightly purge_old_reports beat
task deletes them (FR-40; retention period REPORT_RETENTION_DAYS, default
90 days — implemented in Phase 5, app/tasks.py).
"""

from __future__ import annotations

import io
import json
import logging
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from uuid import UUID
from xml.sax.saxutils import escape as _xml_escape

from sqlalchemy.orm import Session

from app.config import settings
from app.models.auth import User
from app.models.findings import Evidence, Finding, Reachability, Report, RiskScore
from app.models.repos import Repository, Scan
from app.routers.findings import _finding_detail
from app.services.fix_guidance import fix_guidance

logger = logging.getLogger(__name__)

REPORT_SCHEMA_VERSION = 1


def build_report_data(db: Session, scan: Scan, user: User) -> dict:
    """Assemble the full report payload from the API's own serialisers."""
    repo = db.query(Repository).filter(Repository.id == scan.repository_id).first()
    findings = (db.query(Finding).filter(Finding.scan_id == scan.id)
                .outerjoin(RiskScore, RiskScore.finding_id == Finding.id)
                .order_by(RiskScore.final_score.desc().nulls_last(),
                          Finding.created_at.desc()).all())
    items = []
    for f in findings:
        detail = _finding_detail(db, f)
        items.append(detail)
    by_severity = Counter(f["severity"] for f in items)
    by_band = Counter(f.get("risk_band") or "unscored" for f in items)
    by_scanner = Counter(f["scanner"] for f in items)
    top5 = items[:5]
    return {
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "generated_by": user.email,
        "scan": {
            "id": str(scan.id), "status": scan.status,
            "commit_sha": scan.commit_sha, "archive_checksum": scan.archive_checksum,
            "source_filename": scan.source_filename,
            "started_at": scan.started_at.isoformat() if scan.started_at else None,
            "finished_at": scan.finished_at.isoformat() if scan.finished_at else None,
            "created_at": scan.created_at.isoformat() if scan.created_at else None,
            "scanner_versions": scan.scanner_versions or {},
            "error_message": scan.error_message,
        },
        "repository": {
            "id": str(repo.id) if repo else None,
            "name": repo.name if repo else None,
            "url": repo.url if repo else None,
            "source_type": repo.source_type if repo else None,
        },
        "summary": {
            "total_findings": len(items),
            "by_severity": dict(by_severity),
            "by_risk_band": dict(by_band),
            "by_scanner": dict(by_scanner),
            "top_5_risks": [
                {"title": f["title"], "risk_score": f.get("risk_score"),
                 "risk_band": f.get("risk_band"), "severity": f["severity"],
                 "file_path": f["file_path"]}
                for f in top5],
        },
        "findings": items,
        "methodology": {
            "engines": scan.scanner_versions or {},
            "formula_version": "1.0",
            "formula": "0.35*Severity + 0.20*Reachability + 0.15*Exploitability + 0.15*Exposure + 0.15*Confidence",
            "note": ("Risk scores are transparent: every finding carries its five "
                     "inputs and their sources in risk_breakdown, so any score can "
                     "be recomputed by hand."),
        },
    }


def generate_json_bytes(data: dict) -> bytes:
    return json.dumps(data, indent=2, default=str).encode("utf-8")


def generate_pdf_bytes(data: dict) -> bytes:
    """ReportLab PDF: cover, executive summary, findings table, per-finding
    detail with risk breakdown + fix guidance, methodology.

    C-PDF-1: reportlab Paragraph parses a subset of XML/HTML markup, and
    every string below that comes from repo content (repo name, finding
    titles, file paths, descriptions, reachability text) is untrusted —
    a crafted ``<b>`` or stray ``<`` in a file name would otherwise inject
    markup or crash the renderer (a 500 on report generation). All
    untrusted values go through ``esc()``; the only markup left is our
    own literal ``<b>``/``<br/>``. Table cells are plain strings and are
    never markup-parsed, so they need no escaping.
    """
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import (PageBreak, Paragraph, SimpleDocTemplate,
                                    Spacer, Table, TableStyle)

    def esc(v) -> str:
        return _xml_escape("" if v is None else str(v))

    buf = io.BytesIO()
    styles = getSampleStyleSheet()
    h1, h2, body, small = styles["Heading1"], styles["Heading2"], styles["BodyText"], styles["Code"]
    doc = SimpleDocTemplate(buf, pagesize=A4, topMargin=18 * mm, bottomMargin=18 * mm,
                            leftMargin=18 * mm, rightMargin=18 * mm,
                            title=f"RiskScope report — {data['repository']['name']}",
                            author="RiskScope", pageCompression=0)
    # pageCompression=0 keeps the text layer readable in the file, so the
    # report's contents are verifiable without a PDF parser.
    story = []
    scan, repo, summary = data["scan"], data["repository"], data["summary"]
    story.append(Paragraph("RiskScope — Scan Report", h1))
    story.append(Paragraph(f"Repository: {esc(repo['name'] or '—')}", h2))
    story.append(Paragraph(
        f"URL: {esc(repo['url'] or repo['source_type'] or '—')}<br/>"
        f"Commit SHA: {esc(scan['commit_sha'] or '—')}<br/>"
        f"Scan date: {esc(scan['finished_at'] or scan['created_at'] or '—')}<br/>"
        f"Generated: {esc(data['generated_at'])} by {esc(data['generated_by'])}<br/>"
        f"Scan status: {esc(scan['status'])}<br/>"
        f"Report schema version: {esc(data['report_schema_version'])}", body))
    story.append(Spacer(1, 6 * mm))
    story.append(Paragraph("Executive summary", h2))
    story.append(Paragraph(
        f"Total findings: <b>{summary['total_findings']}</b><br/>"
        f"By severity: {esc(summary['by_severity'])}<br/>"
        f"By risk band: {esc(summary['by_risk_band'])}<br/>"
        f"By scanner: {esc(summary['by_scanner'])}", body))
    story.append(Paragraph("Top 5 risks", h2))
    for f in summary["top_5_risks"]:
        story.append(Paragraph(
            f"{esc(f['risk_score'])} ({esc(f['risk_band'])}) — {esc(f['title'])} [{esc(f['file_path'] or '—')}]", body))
    story.append(Paragraph("Findings", h2))
    rows = [["#", "Title", "Severity", "Risk", "File", "Status"]]
    for i, f in enumerate(data["findings"], start=1):
        rows.append([str(i), (f["title"] or "")[:80], f["severity"],
                     str(f.get("risk_score") or "—"), (f["file_path"] or "")[:40],
                     f["status"]])
    table = Table(rows, colWidths=[10 * mm, 62 * mm, 18 * mm, 14 * mm, 38 * mm, 20 * mm],
                  repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("FONTSIZE", (0, 0), (-1, -1), 8),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    story.append(table)
    story.append(PageBreak())
    story.append(Paragraph("Finding details", h1))
    for f in data["findings"]:
        story.append(Paragraph(
            f"{esc(f.get('risk_score'))} ({esc(f.get('risk_band'))}) — {esc(f['title'])}", h2))
        story.append(Paragraph(
            f"Severity: {esc(f['severity'])} · Scanner: {esc(f['scanner'])} · Rule: {esc(f['rule_id'])} · "
            f"Status: {esc(f['status'])}<br/>"
            f"File: {esc(f['file_path'] or '—')}"
            + (f" line {esc(f['line_start'])}" if f.get("line_start") else "")
            + f"<br/>{esc(f['description'] or '')}", body))
        b = f.get("risk_breakdown") or {}
        if b:
            story.append(Paragraph(
                f"Risk breakdown (formula v{esc(b.get('formula_version'))}): "
                f"{esc(b.get('computation', ''))}<br/>"
                f"Inputs: {esc(b.get('inputs', {}))}<br/>"
                f"Sources: {esc(b.get('sources', {}))}", small))
        reach = f.get("reachability") or {}
        if reach:
            story.append(Paragraph(
                f"Reachability: {esc(reach.get('label'))} — {esc(reach.get('reason', ''))}<br/>"
                f"Chain: {esc(' → '.join(reach.get('chain') or []))}", small))
        fix = fix_guidance(f)
        if fix:
            story.append(Paragraph(f"Fix guidance: {esc(fix)}", body))
        story.append(Spacer(1, 4 * mm))
    story.append(Paragraph("Methodology", h1))
    story.append(Paragraph(
        f"Engines: {esc(data['methodology']['engines'])}<br/>"
        f"Formula v{esc(data['methodology']['formula_version'])}: "
        f"{esc(data['methodology']['formula'])}<br/>"
        f"{esc(data['methodology']['note'])}", body))
    doc.build(story)
    return buf.getvalue()


def reports_dir() -> Path:
    d = settings.DATA_DIR / "reports"
    d.mkdir(parents=True, exist_ok=True)
    return d


def create_report(db: Session, scan: Scan, user: User, fmt: str) -> Report:
    """Generate a report synchronously and persist the Report row + file."""
    data = build_report_data(db, scan, user)
    report = Report(scan_id=scan.id, organization_id=_org_id(db, scan),
                    generated_by=user.id, format=fmt, status="pending")
    db.add(report)
    db.flush()
    try:
        content = generate_pdf_bytes(data) if fmt == "pdf" else generate_json_bytes(data)
        ext = "pdf" if fmt == "pdf" else "json"
        path = reports_dir() / f"{report.id}.{ext}"
        path.write_bytes(content)
        report.file_path = str(path)
        report.status = "ready"
    except Exception as exc:
        logger.exception("Report generation failed for scan %s", scan.id)
        report.status = "failed"
        report.error_message = str(exc)[:500]
    db.commit()
    db.refresh(report)
    return report


def _org_id(db: Session, scan: Scan) -> UUID:
    repo = db.query(Repository).filter(Repository.id == scan.repository_id).first()
    return repo.organization_id
