"""Reachability analysis (SRS FR-23, FR-24, FR-25).

Static import/require graph analysis from application entry points.
NO code is executed (C-01): source files are read as text and matched
with regular expressions.

Method
------
1. Collect ``.js/.jsx/.ts/.tsx`` files under the scan root (excluding
   ``node_modules``).
2. Parse ``require('x')``, ``import ... from 'x'``, ``import('x')``.
3. Entry points: ``package.json`` ``main`` plus ``src/index.*``,
   ``src/app.*``, ``src/main.*``, ``src/server.*``, ``bin/*``.
4. BFS from the entry points over local (relative) imports -> the
   reachable file set.
5. For each dependency, decide:
   - imported by a reachable file -> ``reachable`` (chain recorded);
   - imported only by unreachable files -> ``possibly-reachable``;
   - a transitive (lockfile-only) dependency of a reachable direct
     dependency -> ``possibly-reachable`` (the lockfile does not record
     which parent pulls it in, so transitiveness cannot be proven);
   - never imported anywhere (typically a devDependency) ->
     ``unreachable``.
6. For SAST findings (FR-24): the finding's file in the reachable set
   -> ``reachable``; otherwise ``possibly-reachable`` (JavaScript's
   dynamic loading means a statically unreachable file cannot be proven
   dead — so SAST findings are never labelled ``unreachable`` here;
   that limitation is documented in docs/PHASE3_REPORT.md).

Labels stored: the SRS labels (``reachable`` / ``possibly-reachable`` /
``unreachable``) are kept in ``reachability.analysis_detail`` as JSON
(the ``reachability_status`` column's check constraint only allows
``reachable`` / ``unreachable`` / ``unknown``, so ``possibly-reachable``
maps to ``unknown`` there — a documented schema divergence, see
docs/PHASE5_REPORT.md).
"""

from __future__ import annotations

import json
import re
from collections import deque
from pathlib import Path

JS_EXTS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}

_REQUIRE_RE = re.compile(r"""require\(\s*['"]([^'"]+)['"]\s*\)""")
_IMPORT_FROM_RE = re.compile(r"""from\s+['"]([^'"]+)['"]""")
_IMPORT_SIDE_RE = re.compile(r"""import\s+['"]([^'"]+)['"]""")
_IMPORT_DYNAMIC_RE = re.compile(r"""import\(\s*['"]([^'"]+)['"]\s*\)""")
_COMMENT_LINE_RE = re.compile(r"//.*")
_COMMENT_BLOCK_RE = re.compile(r"/\*.*?\*/", re.DOTALL)


def _strip_comments(text: str) -> str:
    # Best-effort only: a `//` inside a string literal is also stripped.
    # Reachability is a ranking signal, not a proof — see module docstring.
    text = _COMMENT_BLOCK_RE.sub("", text)
    return "\n".join(_COMMENT_LINE_RE.sub("", line) for line in text.splitlines())


def _parse_imports(source: str) -> list[str]:
    text = _strip_comments(source)
    found: list[str] = []
    for rx in (_REQUIRE_RE, _IMPORT_FROM_RE, _IMPORT_SIDE_RE, _IMPORT_DYNAMIC_RE):
        found.extend(rx.findall(text))
    return found


def _package_name(specifier: str) -> str:
    """Bare specifier -> package name ('@scope/name' or 'name')."""
    if specifier.startswith("@"):
        parts = specifier.split("/")
        return "/".join(parts[:2]) if len(parts) >= 2 else specifier
    return specifier.split("/")[0]


def _resolve_local(from_file: Path, specifier: str, root: Path) -> Path | None:
    """Resolve a relative import to a file under root, or None."""
    if not specifier.startswith("."):
        return None
    base = (from_file.parent / specifier).resolve()
    candidates = [base]
    if base.suffix == "":
        candidates = [base.with_suffix(ext) for ext in JS_EXTS]
        candidates += [base / f"index{ext}" for ext in JS_EXTS]
    for cand in candidates:
        try:
            if cand.is_file() and cand.resolve().is_relative_to(root.resolve()):
                return cand.resolve()
        except (OSError, ValueError):
            continue
    return None


def _entry_points(root: Path, package_subdir: str | None) -> list[Path]:
    base = root / package_subdir if package_subdir else root
    entries: list[Path] = []
    try:
        pkg = json.loads((base / "package.json").read_text())
        main = pkg.get("main") if isinstance(pkg, dict) else None
        if isinstance(main, str):
            cand = (base / main).resolve()
            if cand.is_file():
                entries.append(cand)
    except (json.JSONDecodeError, OSError):
        pass
    for pattern in ("src/index.*", "src/app.*", "src/main.*", "src/server.*"):
        for cand in sorted(base.glob(pattern)):
            if cand.suffix in JS_EXTS and cand.is_file():
                entries.append(cand.resolve())
    for cand in sorted((base / "bin").glob("*")) if (base / "bin").is_dir() else []:
        if cand.is_file():
            entries.append(cand.resolve())
    return entries


class ReachabilityGraph:
    """Import graph for one scanned repository."""

    def __init__(self, root: Path, package_subdir: str | None = None):
        self.root = root.resolve()
        self.base = (self.root / package_subdir).resolve() if package_subdir else self.root
        self.files: list[Path] = []
        self.local_imports: dict[Path, list[Path]] = {}
        self.package_imports: dict[Path, list[str]] = {}
        self._build()

    def _build(self) -> None:
        for path in sorted(self.base.rglob("*")):
            if not path.is_file() or path.suffix not in JS_EXTS:
                continue
            if "node_modules" in path.parts:
                continue
            resolved = path.resolve()
            self.files.append(resolved)
            try:
                source = path.read_text(errors="ignore")
            except OSError:
                continue
            local: list[Path] = []
            pkgs: list[str] = []
            for spec in _parse_imports(source):
                target = _resolve_local(resolved, spec, self.base)
                if target is not None:
                    local.append(target)
                elif not spec.startswith("."):
                    pkgs.append(_package_name(spec))
            self.local_imports[resolved] = local
            self.package_imports[resolved] = pkgs

    def reachable_files(self) -> tuple[set[Path], dict[Path, list[Path]]]:
        """BFS from entry points. Returns (reachable set, parent map for
        reconstructing the shortest entry -> file chain)."""
        entries = _entry_points(self.base, None)
        reachable: set[Path] = set()
        parent: dict[Path, list[Path]] = {}
        queue: deque[Path] = deque()
        for entry in entries:
            if entry in self.local_imports and entry not in reachable:
                reachable.add(entry)
                parent[entry] = []
                queue.append(entry)
        while queue:
            current = queue.popleft()
            for nxt in self.local_imports.get(current, []):
                if nxt not in reachable:
                    reachable.add(nxt)
                    parent[nxt] = parent[current] + [current]
                    queue.append(nxt)
        return reachable, parent

    def package_reachability(self, package: str, *, is_direct: bool,
                             any_direct_reachable: bool,
                             is_dev: bool = False) -> tuple[str, list[str], str]:
        """Decide a dependency's label. Returns (label, chain, reason)."""
        reachable, parent = self.reachable_files()
        chain_files: list[str] = []
        for f in sorted(reachable):
            if package in self.package_imports.get(f, []):
                chain = parent.get(f, []) + [f]
                chain_files = [self._rel(p) for p in chain]
                return ("reachable", chain_files + [f"package:{package}"],
                        f"Imported by reachable file {self._rel(f)}")
        for f in sorted(set(self.files) - reachable):
            if package in self.package_imports.get(f, []):
                return ("possibly-reachable", [self._rel(f), f"package:{package}"],
                        f"Imported only by {self._rel(f)}, which is not reachable from an entry point")
        if is_dev:
            return ("unreachable", [],
                    "Development-only dependency, never imported by application source")
        if not is_direct and any_direct_reachable:
            return ("possibly-reachable", [f"package:{package}"],
                    "Transitive dependency of a reachable package (lockfile does not record the parent)")
        return ("unreachable", [],
                "Not imported by any application source file")

    def file_reachability(self, file_path: str | None) -> tuple[str, list[str], str]:
        """Reachability of a SAST finding's file (FR-24)."""
        if not file_path:
            return ("possibly-reachable", [], "No file recorded for this finding")
        reachable, parent = self.reachable_files()
        target = (self.base / file_path).resolve()
        if target in reachable:
            chain = parent.get(target, []) + [target]
            return ("reachable", [self._rel(p) for p in chain],
                    f"File {file_path} is reachable from an entry point")
        if target in self.local_imports:
            return ("possibly-reachable", [file_path],
                    "File is not reachable from a known entry point via static imports; dynamic loading cannot be ruled out")
        return ("possibly-reachable", [file_path],
                "File is not part of the static import graph; dynamic loading cannot be ruled out")

    def _rel(self, path: Path) -> str:
        try:
            return str(path.relative_to(self.base))
        except ValueError:
            return path.name
