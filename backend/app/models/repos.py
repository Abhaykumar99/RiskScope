"""Repository + scan models — DATABASE.md §3.4–§3.5.

Extensions to spec'd tables (documented, required by SRS FR-12):
- repositories.upload_path / upload_filename: where a ZIP upload is stored
  until ingest deletes it (ARCHITECTURE §5.3).
- repositories.package_subdir: user-declared subdirectory holding
  package.json (SRS A-04 / FR-11).
- scans.commit_sha / scans.archive_checksum: the immutable ingest record
  (FR-12) — commit SHA for Git sources, SHA-256 of the archive for ZIPs.
- scans.source_filename: original upload filename (FR-12).
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, CheckConstraint, DateTime, ForeignKey, String, Text
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import Uuid

from app.models.base import Base, TimestampMixin, UpdatedMixin, scan_status_enum, uuid_pk


class Repository(Base, UpdatedMixin):
    __tablename__ = "repositories"
    __table_args__ = (
        CheckConstraint("source_type IN ('git_url', 'upload')", name="ck_repositories_source_type"),
        CheckConstraint("status IN ('pending', 'ready', 'error')", name="ck_repositories_status"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    organization_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("organizations.id", ondelete="CASCADE"), nullable=False, index=True)
    name: Mapped[str] = mapped_column(String(200), nullable=False)
    source_type: Mapped[str] = mapped_column(String(20), nullable=False)
    url: Mapped[str | None] = mapped_column(String(2000), nullable=True)
    default_branch: Mapped[str] = mapped_column(String(200), nullable=False, default="main")
    scan_schedule: Mapped[str | None] = mapped_column(String(100), nullable=True)
    auto_report: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, default="pending")
    last_scan_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    upload_path: Mapped[str | None] = mapped_column(String(2000), nullable=True)
    upload_filename: Mapped[str | None] = mapped_column(String(500), nullable=True)
    package_subdir: Mapped[str | None] = mapped_column(String(500), nullable=True)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class Scan(Base, TimestampMixin):
    __tablename__ = "scans"
    __table_args__ = (
        CheckConstraint("trigger_type IN ('manual', 'scheduled', 'api_key')", name="ck_scans_trigger_type"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    repository_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("repositories.id", ondelete="CASCADE"), nullable=False, index=True)
    triggered_by: Mapped[uuid.UUID | None] = mapped_column(Uuid, ForeignKey("users.id", ondelete="SET NULL"), nullable=True)
    status: Mapped[str] = mapped_column(scan_status_enum(), nullable=False, default="queued", index=True)
    trigger_type: Mapped[str] = mapped_column(String(20), nullable=False, default="manual")
    scanner_versions: Mapped[dict] = mapped_column(JSONB, nullable=False, default=dict)
    error_message: Mapped[str | None] = mapped_column(Text, nullable=True)
    commit_sha: Mapped[str | None] = mapped_column(String(64), nullable=True)
    archive_checksum: Mapped[str | None] = mapped_column(String(64), nullable=True)
    source_filename: Mapped[str | None] = mapped_column(String(500), nullable=True)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
