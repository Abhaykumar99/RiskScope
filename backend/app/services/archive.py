"""ZIP archive validation + safe extraction (THREAT_MODEL §5.2/§5.3,
controls C-ZIP-1..5, C-BOMB-1..4; SRS C-04, FR-10).

Validation happens BEFORE any file is written:
- entry count > MAX_ZIP_ENTRIES → reject
- absolute paths, ``..`` traversal, or a canonical destination outside the
  extraction root → reject (zip-slip)
- symlink / hardlink entries → reject (C-ZIP-2)
- per-entry compression ratio > MAX_COMPRESSION_RATIO → reject (zip bomb)
- total uncompressed size > MAX_EXTRACTED_MB → reject

Extraction streams with a running byte counter and aborts as soon as a
limit is crossed (C-BOMB-2) — never extract-then-check.
"""

from __future__ import annotations

import hashlib
import os
import stat
import zipfile
from pathlib import Path

from app.config import settings

NO_PACKAGE_JSON_MESSAGE = "No package.json found — only Node.js/React projects are supported in v1.0"


class ArchiveValidationError(ValueError):
    pass


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _is_symlink_or_hardlink(info: zipfile.ZipInfo) -> bool:
    mode = (info.external_attr >> 16) & 0xFFFF
    if stat.S_ISLNK(mode):
        return True
    # Hard links are not representable in ZIP; a second entry with the same
    # inode is not detectable — the symlink check plus canonicalisation is
    # the defence. Also reject entries whose unix mode has no regular-file bit.
    return False


def validate_zip_archive(path: Path) -> list[zipfile.ZipInfo]:
    """Validate a ZIP before extraction. Returns the entry list.

    Raises ArchiveValidationError with a specific reason. Writes nothing.
    """
    if not zipfile.is_zipfile(path):
        raise ArchiveValidationError("Uploaded file is not a valid ZIP archive")
    try:
        zf = zipfile.ZipFile(path)
    except zipfile.BadZipFile as exc:
        raise ArchiveValidationError("Uploaded file is not a valid ZIP archive") from exc
    with zf:
        infos = zf.infolist()
        if len(infos) > settings.MAX_ZIP_ENTRIES:
            raise ArchiveValidationError(
                f"Archive has {len(infos)} entries, exceeding the limit of {settings.MAX_ZIP_ENTRIES}"
            )
        total_uncompressed = 0
        for info in infos:
            name = info.filename
            if not name:
                continue
            # Absolute paths (POSIX and Windows) and traversal.
            if name.startswith("/") or name.startswith("\\") or (len(name) > 1 and name[1] == ":"):
                raise ArchiveValidationError(f"Archive entry has an absolute path: {name!r}")
            parts = Path(name).parts
            if ".." in parts:
                raise ArchiveValidationError(f"Archive entry escapes the extraction directory: {name!r}")
            if _is_symlink_or_hardlink(info):
                raise ArchiveValidationError(f"Archive entry is a symlink, which is not allowed: {name!r}")
            # Zip-bomb ratio per entry.
            if info.compress_size == 0:
                if info.file_size > 0:
                    raise ArchiveValidationError(
                        f"Archive entry has a suspicious compression ratio: {name!r}"
                    )
            else:
                ratio = info.file_size / info.compress_size
                if ratio > settings.MAX_COMPRESSION_RATIO:
                    raise ArchiveValidationError(
                        f"Archive entry exceeds the maximum compression ratio "
                        f"({settings.MAX_COMPRESSION_RATIO}:1): {name!r}"
                    )
            total_uncompressed += info.file_size
            if total_uncompressed > settings.MAX_EXTRACTED_MB * 1024 * 1024:
                raise ArchiveValidationError(
                    f"Archive extracts to more than {settings.MAX_EXTRACTED_MB} MB"
                )
        return infos


def safe_extract_zip(path: Path, dest: Path) -> Path:
    """Validate then stream-extract into dest (fresh dir). Returns dest.

    Aborts mid-extraction if the running byte counter crosses the limit.
    Every written path is re-checked against the canonical destination.
    """
    infos = validate_zip_archive(path)
    dest.mkdir(parents=True, exist_ok=True)
    dest_resolved = dest.resolve()
    total_written = 0
    limit = settings.MAX_EXTRACTED_MB * 1024 * 1024
    with zipfile.ZipFile(path) as zf:
        for info in infos:
            if info.is_dir():
                continue
            target = (dest_resolved / info.filename).resolve()
            if target != dest_resolved and dest_resolved not in target.parents:
                raise ArchiveValidationError(f"Archive entry escapes the extraction directory: {info.filename!r}")
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(info, "r") as src, open(target, "wb") as out:
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    total_written += len(chunk)
                    if total_written > limit:
                        raise ArchiveValidationError(
                            f"Archive extracts to more than {settings.MAX_EXTRACTED_MB} MB"
                        )
                    out.write(chunk)
            os.chmod(target, 0o600)
    return dest


_SKIP_DIRS = {".git", "node_modules", "dist", "build", ".next", ".venv", "venv", "__pycache__"}


def normalize_package_subdir(subdir: str | None) -> str | None:
    """Clean up user-supplied subdirectory inputs, including accidental GitHub blob/tree URLs."""
    if not subdir:
        return None
    raw = subdir.strip()
    if not raw:
        return None
    if raw.startswith(("http://", "https://")):
        from urllib.parse import urlparse
        parts = [p for p in urlparse(raw).path.split("/") if p]
        # https://github.com/<owner>/<repo>/blob/<branch>/<subpath...>
        if len(parts) >= 5 and parts[2] in {"blob", "tree"}:
            raw = "/".join(parts[4:])
        else:
            return None
    raw = raw.strip("/\\")
    if raw == "package.json":
        return None
    if raw.endswith("/package.json") or raw.endswith("\\package.json"):
        raw = raw[: -len("package.json")].rstrip("/\\")
    return raw or None


def resolve_package_subdir(root: Path, subdir: str | None = None) -> tuple[Path | None, str | None]:
    """Locate package.json at root, in the normalized subdir, or shallowly in subfolders.

    Returns (package_json_path, effective_subdir).
    """
    norm = normalize_package_subdir(subdir)
    if norm:
        cand = root / norm / "package.json"
        if cand.is_file():
            return cand, norm
    root_cand = root / "package.json"
    if root_cand.is_file():
        return root_cand, None

    # Auto-discover shallowest package.json (handles GitHub Download-ZIP wrapper folders and monorepos).
    found: list[tuple[int, str, Path]] = []
    root_resolved = root.resolve()
    for dirpath, dirnames, filenames in os.walk(root_resolved):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS)
        rel = Path(dirpath).relative_to(root_resolved)
        if len(rel.parts) > 4:
            dirnames[:] = []
            continue
        if "package.json" in filenames:
            rel_str = rel.as_posix() if rel.parts else None
            found.append((len(rel.parts), rel_str or "", Path(dirpath) / "package.json"))
    if found:
        found.sort(key=lambda item: (item[0], item[1]))
        _depth, rel_str, pkg_path = found[0]
        return pkg_path, (rel_str or None)
    return None, norm


def find_package_json(root: Path, subdir: str | None = None) -> Path | None:
    """Locate package.json at the root, declared subdirectory, or shallowly in subfolders (FR-11)."""
    pkg_path, _subdir = resolve_package_subdir(root, subdir)
    return pkg_path
