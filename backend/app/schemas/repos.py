"""Pydantic schemas for organisations, repositories, scans, findings."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, Field


# ---------------------------------------------------------- organisations
class OrganizationCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)


class OrganizationOut(BaseModel):
    id: uuid.UUID
    name: str
    slug: str
    created_at: datetime


class MemberOut(BaseModel):
    user_id: uuid.UUID
    email: str
    full_name: str
    role: str
    created_at: datetime


class MemberRoleChange(BaseModel):
    role: str = Field(pattern="^(admin|analyst|viewer)$")


# ----------------------------------------------------------- repositories
class RepositoryCreateURL(BaseModel):
    source_type: str = "git_url"
    url: str
    name: str | None = None
    default_branch: str = "main"
    package_subdir: str | None = None


class RepositoryOut(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    name: str
    source_type: str
    url: str | None
    default_branch: str
    status: str
    package_subdir: str | None = None
    upload_filename: str | None = None
    last_scan_at: datetime | None = None
    created_at: datetime


class RepositoryPatch(BaseModel):
    name: str | None = Field(default=None, max_length=200)
    default_branch: str | None = Field(default=None, max_length=200)
    scan_schedule: str | None = None
    auto_report: bool | None = None
    package_subdir: str | None = None


# ------------------------------------------------------------------ scans
class ScanOut(BaseModel):
    id: uuid.UUID
    repository_id: uuid.UUID
    triggered_by: uuid.UUID | None
    status: str
    trigger_type: str
    scanner_versions: dict
    error_message: str | None
    commit_sha: str | None
    archive_checksum: str | None
    source_filename: str | None
    started_at: datetime | None
    finished_at: datetime | None
    created_at: datetime


class ScanStatusOut(BaseModel):
    id: uuid.UUID
    status: str
    error_message: str | None
    started_at: datetime | None
    finished_at: datetime | None


# --------------------------------------------------------------- findings
class FindingOut(BaseModel):
    id: uuid.UUID
    scan_id: uuid.UUID
    repository_id: uuid.UUID
    organization_id: uuid.UUID
    scanner: str
    rule_id: str
    title: str
    description: str
    severity: str
    status: str
    category: str
    file_path: str | None
    line_start: int | None
    line_end: int | None
    fingerprint: str
    created_at: datetime


class Paginated(BaseModel):
    total: int
    page: int
    size: int
    items: list
