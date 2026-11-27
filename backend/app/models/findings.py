"""Findings-domain models — DATABASE.md §3.6–§3.12.

Phase 1 creates ALL of these tables (empty — no scanner runs in Phase 1,
so no finding/evidence/dependency/secret/reachability/risk-score/report row
is ever written by Phase 1 code). Read endpoints exist; they return empty
results until Phase 2 populates the tables.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    Numeric,
    String,
    Text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import Uuid

from app.models.base import (
    Base,
    TimestampMixin,
    UpdatedMixin,
    finding_status_enum,
    now_utc,
    severity_enum,
    uuid_pk,
)


class Finding(Base, UpdatedMixin):
    __tablename__ = "findings"
    __table_args__ = (
        CheckConstraint("scanner IN ('semgrep', 'gitleaks', 'osv')", name="ck_findings_scanner"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    scan_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    repository_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("repositories.id", ondelete="CASCADE"), nullable=False)
    organization_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    scanner: Mapped[str] = mapped_column(String(20), nullable=False)
    rule_id: Mapped[str] = mapped_column(String(200), nullable=False)
    title: Mapped[str] = mapped_column(String(500), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False)
    severity: Mapped[str] = mapped_column(severity_enum(), nullable=False)
    status: Mapped[str] = mapped_column(finding_status_enum(), nullable=False, default="open")
    category: Mapped[str] = mapped_column(String(100), nullable=False)
    file_path: Mapped[str | None] = mapped_column(String(2000), nullable=True)
    line_start: Mapped[int | None] = mapped_column(Integer, nullable=True)
    line_end: Mapped[int | None] = mapped_column(Integer, nullable=True)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    triage_note: Mapped[str | None] = mapped_column(Text, nullable=True)
    triaged_by: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    triaged_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Evidence(Base, TimestampMixin):
    __tablename__ = "evidences"

    id: Mapped[uuid.UUID] = uuid_pk()
    finding_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    evidence_type: Mapped[str] = mapped_column(String(30), nullable=False)
    scanner: Mapped[str] = mapped_column(String(20), nullable=False)
    file_path: Mapped[str | None] = mapped_column(String(2000), nullable=True)
    line_start: Mapped[int | None] = mapped_column(Integer, nullable=True)
    line_end: Mapped[int | None] = mapped_column(Integer, nullable=True)
    snippet: Mapped[str | None] = mapped_column(Text, nullable=True)
    raw_output: Mapped[dict | None] = mapped_column(JSONB, nullable=True)


class Dependency(Base, TimestampMixin):
    __tablename__ = "dependencies"

    id: Mapped[uuid.UUID] = uuid_pk()
    repository_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("repositories.id", ondelete="CASCADE"), nullable=False)
    scan_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    ecosystem: Mapped[str] = mapped_column(String(50), nullable=False)
    name: Mapped[str] = mapped_column(String(500), nullable=False)
    version: Mapped[str] = mapped_column(String(100), nullable=False)
    manifest_path: Mapped[str] = mapped_column(String(2000), nullable=False)
    is_direct: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)


class Secret(Base, UpdatedMixin):
    __tablename__ = "secrets"

    id: Mapped[uuid.UUID] = uuid_pk()
    finding_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, index=True)
    scan_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False)
    secret_type: Mapped[str] = mapped_column(String(100), nullable=False)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    is_revoked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="open")


class Reachability(Base, TimestampMixin):
    __tablename__ = "reachability"
    __table_args__ = (
        CheckConstraint("finding_id IS NOT NULL OR dependency_id IS NOT NULL", name="ck_reachability_target"),
        CheckConstraint("reachability_status IN ('reachable', 'unreachable', 'unknown')", name="ck_reachability_status"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    finding_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("findings.id", ondelete="CASCADE"), nullable=True, index=True)
    dependency_id: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("dependencies.id", ondelete="CASCADE"), nullable=True, index=True)
    reachability_status: Mapped[str] = mapped_column(String(20), nullable=False)
    analysis_detail: Mapped[str | None] = mapped_column(Text, nullable=True)


class RiskScore(Base):
    __tablename__ = "risk_scores"

    id: Mapped[uuid.UUID] = uuid_pk()
    finding_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("findings.id", ondelete="CASCADE"), nullable=False, unique=True)
    base_score: Mapped[float] = mapped_column(Numeric(4, 2), nullable=False)
    exploitability_score: Mapped[float] = mapped_column(Numeric(4, 2), nullable=False)
    reachability_factor: Mapped[float] = mapped_column(Numeric(3, 2), nullable=False)
    final_score: Mapped[float] = mapped_column(Numeric(4, 2), nullable=False)
    risk_band: Mapped[str] = mapped_column(String(20), nullable=False)
    breakdown: Mapped[dict] = mapped_column(JSONB, nullable=False)
    computed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=now_utc)


class Report(Base, TimestampMixin):
    __tablename__ = "reports"
    __table_args__ = (
        CheckConstraint("format IN ('pdf', 'json')", name="ck_reports_format"),
        CheckConstraint("status IN ('pending', 'ready', 'failed')", name="ck_reports_status"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    scan_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("scans.id", ondelete="CASCADE"), nullable=False, index=True)
    organization_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False)
    generated_by: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    format: Mapped[str] = mapped_column(String(10), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")
    file_path: Mapped[str | None] = mapped_column(String(2000), nullable=True)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
