"""Shared SQLAlchemy helpers: enums + timestamp mixin (DATABASE.md §1, §4)."""

from __future__ import annotations

import enum
import uuid
from datetime import datetime

from sqlalchemy import DateTime, Enum as SAEnum
from sqlalchemy.dialects.postgresql import UUID as PGUUID
from sqlalchemy.orm import Mapped, mapped_column
from sqlalchemy.types import Uuid

from app.db import Base


class RoleEnum(str, enum.Enum):
    admin = "admin"
    analyst = "analyst"
    viewer = "viewer"


class ScanStatusEnum(str, enum.Enum):
    queued = "queued"
    running = "running"
    completed = "completed"
    partial = "partial"
    failed = "failed"
    cancelled = "cancelled"


class SeverityEnum(str, enum.Enum):
    critical = "critical"
    high = "high"
    medium = "medium"
    low = "low"
    info = "info"


class FindingStatusEnum(str, enum.Enum):
    open = "open"
    confirmed = "confirmed"
    false_positive = "false_positive"
    suppressed = "suppressed"
    resolved = "resolved"


def role_enum():
    return SAEnum(RoleEnum, name="role_enum", native_enum=True, values_callable=lambda e: [m.value for m in e])


def scan_status_enum():
    return SAEnum(ScanStatusEnum, name="scan_status_enum", native_enum=True, values_callable=lambda e: [m.value for m in e])


def severity_enum():
    return SAEnum(SeverityEnum, name="severity_enum", native_enum=True, values_callable=lambda e: [m.value for m in e])


def finding_status_enum():
    return SAEnum(FindingStatusEnum, name="finding_status_enum", native_enum=True, values_callable=lambda e: [m.value for m in e])


def uuid_pk() -> Mapped[uuid.UUID]:
    return mapped_column(Uuid, primary_key=True, default=uuid.uuid4)


def now_utc() -> datetime:
    from app.security import utcnow

    return utcnow()


class TimestampMixin:
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, default=now_utc)


class UpdatedMixin(TimestampMixin):
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=now_utc, onupdate=now_utc
    )


__all__ = [
    "Base",
    "RoleEnum",
    "ScanStatusEnum",
    "SeverityEnum",
    "FindingStatusEnum",
    "role_enum",
    "scan_status_enum",
    "severity_enum",
    "finding_status_enum",
    "uuid_pk",
    "now_utc",
    "TimestampMixin",
    "UpdatedMixin",
    "PGUUID",
]
