"""Repository + scan-creation router — ARCHITECTURE §9.3/§9.4, SRS FR-08–FR-14.

POST /organizations/{org_id}/repositories accepts either:
- JSON: {"source_type": "git_url", "url": "https://github.com/<owner>/<repo>", ...}
- multipart/form-data: file=ZIP upload (+ optional name / package_subdir)

Viewer role cannot create repositories or scans (403, FR-42).
"""

from __future__ import annotations

import hashlib
import uuid
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Request, UploadFile, status
from sqlalchemy.orm import Session

from app.config import settings
from app.db import get_db
from app.deps import get_current_user, get_request_ip, require_org_role, require_repo_access
from app.models.auth import User
from app.models.repos import Repository, Scan
from app.schemas.repos import RepositoryOut, RepositoryPatch, ScanOut
from app.services.audit import log_audit
from app.services.archive import ArchiveValidationError, validate_zip_archive
from app.services.github_client import GithubUnavailable, check_repo_public
from app.services.ssrf import SSRFError, validate_github_repo_url
from app.tasks import ingest_scan

router = APIRouter(tags=["repositories"])


def _repo_out(repo: Repository) -> RepositoryOut:
    return RepositoryOut(
        id=repo.id, organization_id=repo.organization_id, name=repo.name,
        source_type=repo.source_type, url=repo.url, default_branch=repo.default_branch,
        status=repo.status, package_subdir=repo.package_subdir,
        upload_filename=repo.upload_filename, last_scan_at=repo.last_scan_at,
        created_at=repo.created_at)


@router.get("/organizations/{org_id}/repositories", response_model=list[RepositoryOut])
def list_repos(org_id: uuid.UUID, db: Session = Depends(get_db),
               ctx=Depends(require_org_role("viewer"))):
    _user, _member, _org = ctx
    rows = (db.query(Repository)
            .filter(Repository.organization_id == org_id, Repository.deleted_at.is_(None))
            .order_by(Repository.created_at.desc()).all())
    return [_repo_out(r) for r in rows]


@router.post("/organizations/{org_id}/repositories", response_model=RepositoryOut,
             status_code=status.HTTP_201_CREATED)
async def create_repo(org_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                      ctx=Depends(require_org_role("analyst"))):
    """Create a repository by GitHub URL (JSON) or ZIP upload (multipart)."""
    user, _member, _org = ctx
    ip = get_request_ip(request)
    content_type = request.headers.get("content-type", "")

    if "multipart/form-data" in content_type:
        form = await request.form()
        upload = form.get("file")
        if upload is None or not hasattr(upload, "filename"):
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="ZIP file is required")
        name = form.get("name") or None
        package_subdir = form.get("package_subdir") or form.get("subdirectory") or None
        repo = _create_repo_from_upload(db, org_id, user, upload, name, package_subdir, ip)
    else:
        try:
            body = await request.json()
        except Exception:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="Invalid JSON body")
        repo = _create_repo_from_url(db, org_id, user, body, ip)
    db.commit()
    return _repo_out(repo)


def _create_repo_from_url(db, org_id, user, body, ip) -> Repository:
    url = (body.get("url") or "").strip()
    if not url:
        raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail="url is required")
    try:
        owner, repo_name = validate_github_repo_url(url)
    except SSRFError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    try:
        info = check_repo_public(owner, repo_name)
    except GithubUnavailable as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc))
    if not info["exists"]:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND,
                            detail="Repository not found or is private. "
                                   "Private repositories need GitHub OAuth authorisation (FR-09).")
    if not info["is_public"]:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN,
                            detail="Repository is private. Connect GitHub via OAuth and select it from your repositories.")
    name = body.get("name") or repo_name
    repo = Repository(
        organization_id=org_id, name=name, source_type="git_url",
        url=f"https://github.com/{owner}/{repo_name}",
        default_branch=body.get("default_branch") or info["default_branch"],
        package_subdir=body.get("package_subdir") or body.get("subdirectory") or None,
        status="pending",
    )
    db.add(repo)
    db.flush()
    log_audit(db, action="repository.created", entity_type="repository", entity_id=repo.id,
              user_id=user.id, organization_id=org_id,
              details={"source_type": "git_url", "url": repo.url}, ip_address=ip)
    return repo


def _create_repo_from_upload(db, org_id, user, upload: UploadFile, name, package_subdir, ip) -> Repository:
    filename = upload.filename or "upload.zip"
    if not filename.lower().endswith(".zip"):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Only .zip archives are accepted")
    upload_dir = settings.DATA_DIR / "uploads" / str(org_id)
    upload_dir.mkdir(parents=True, exist_ok=True)
    tmp_path = upload_dir / f"{uuid.uuid4()}.zip"
    # Stream to disk with a running byte counter (size cap enforced early).
    limit = settings.MAX_UPLOAD_MB * 1024 * 1024
    written = 0
    hasher = hashlib.sha256()
    try:
        with open(tmp_path, "wb") as out:
            while True:
                chunk = upload.file.read(1024 * 1024)
                if not chunk:
                    break
                written += len(chunk)
                if written > limit:
                    raise HTTPException(status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
                                        detail=f"Upload exceeds the {settings.MAX_UPLOAD_MB} MB limit")
                hasher.update(chunk)
                out.write(chunk)
    except HTTPException:
        tmp_path.unlink(missing_ok=True)
        raise
    # Validate BEFORE any extraction or DB commit of the repo (C-04).
    try:
        validate_zip_archive(tmp_path)
    except ArchiveValidationError as exc:
        tmp_path.unlink(missing_ok=True)
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    repo = Repository(
        organization_id=org_id, name=name or Path(filename).stem, source_type="upload",
        url=None, upload_path=str(tmp_path), upload_filename=filename,
        package_subdir=package_subdir, status="pending",
    )
    db.add(repo)
    db.flush()
    log_audit(db, action="repository.created", entity_type="repository", entity_id=repo.id,
              user_id=user.id, organization_id=org_id,
              details={"source_type": "upload", "filename": filename,
                       "archive_checksum": hasher.hexdigest()}, ip_address=ip)
    return repo


@router.get("/repositories/{repo_id}", response_model=RepositoryOut)
def get_repo(repo_id: uuid.UUID, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    repo, _m = require_repo_access(repo_id, user, db)
    return _repo_out(repo)


@router.patch("/repositories/{repo_id}", response_model=RepositoryOut)
def patch_repo(repo_id: uuid.UUID, body: RepositoryPatch, db: Session = Depends(get_db),
               user: User = Depends(get_current_user)):
    repo, _m = require_repo_access(repo_id, user, db, min_role="analyst")
    if body.name is not None:
        repo.name = body.name
    if body.default_branch is not None:
        repo.default_branch = body.default_branch
    if body.scan_schedule is not None:
        repo.scan_schedule = body.scan_schedule
    if body.auto_report is not None:
        repo.auto_report = body.auto_report
    if body.package_subdir is not None:
        repo.package_subdir = body.package_subdir
    db.commit()
    return _repo_out(repo)


@router.delete("/repositories/{repo_id}")
def delete_repo(repo_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                user: User = Depends(get_current_user)):
    repo, _m = require_repo_access(repo_id, user, db, min_role="analyst")
    from app.security import utcnow
    repo.deleted_at = utcnow()
    log_audit(db, action="repository.deleted", entity_type="repository", entity_id=repo.id,
              user_id=user.id, organization_id=repo.organization_id, ip_address=get_request_ip(request))
    db.commit()
    return {"detail": "Repository deleted"}


# --------------------------------------------------------------------- scans
def _scan_out(scan: Scan) -> ScanOut:
    return ScanOut(
        id=scan.id, repository_id=scan.repository_id, triggered_by=scan.triggered_by,
        status=scan.status, trigger_type=scan.trigger_type,
        scanner_versions=scan.scanner_versions or {}, error_message=scan.error_message,
        commit_sha=scan.commit_sha, archive_checksum=scan.archive_checksum,
        source_filename=scan.source_filename, started_at=scan.started_at,
        finished_at=scan.finished_at, created_at=scan.created_at)


@router.get("/repositories/{repo_id}/scans", response_model=list[ScanOut])
def list_scans(repo_id: uuid.UUID, db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    repo, _m = require_repo_access(repo_id, user, db)
    rows = (db.query(Scan).filter(Scan.repository_id == repo.id)
            .order_by(Scan.created_at.desc()).all())
    return [_scan_out(s) for s in rows]


@router.post("/repositories/{repo_id}/scans", response_model=ScanOut, status_code=status.HTTP_201_CREATED)
def create_scan(repo_id: uuid.UUID, request: Request, db: Session = Depends(get_db),
                user: User = Depends(get_current_user)):
    repo, _m = require_repo_access(repo_id, user, db, min_role="analyst")
    # FR-13: dedup — an identical repo with a scan queued/running returns the existing scan.
    active = (db.query(Scan).filter(Scan.repository_id == repo.id,
                                     Scan.status.in_(("queued", "running")))
              .order_by(Scan.created_at.desc()).first())
    if active is not None:
        return _scan_out(active)
    # FR-14: per-user concurrent-scan limit (default 2).
    running_count = (db.query(Scan).filter(Scan.triggered_by == user.id,
                                           Scan.status.in_(("queued", "running"))).count())
    if running_count >= settings.MAX_CONCURRENT_SCANS_PER_USER:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Concurrent scan limit reached ({settings.MAX_CONCURRENT_SCANS_PER_USER}). "
                   "Wait for a running scan to finish.")
    scan = Scan(repository_id=repo.id, triggered_by=user.id, status="queued", trigger_type="manual")
    db.add(scan)
    db.flush()
    log_audit(db, action="scan.created", entity_type="scan", entity_id=scan.id,
              user_id=user.id, organization_id=repo.organization_id, ip_address=get_request_ip(request))
    db.commit()
    # Enqueue ingest (eager in tests, via Redis in production). In eager
    # mode the task already ran in another session, so refresh to return
    # the current status instead of the stale in-memory row.
    ingest_scan.delay(str(scan.id))
    db.refresh(scan)
    return _scan_out(scan)
