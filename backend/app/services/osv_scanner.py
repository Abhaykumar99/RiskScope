"""OSV dependency scanner (SRS FR-16, FR-19).

Builds an SBOM from the project's manifests (``package.json`` +
``package-lock.json`` / ``yarn.lock`` / ``pnpm-lock.yaml``) and queries
the OSV API (``POST https://api.osv.dev/v1/querybatch``) for every
dependency. Only package names + versions leave the platform (SRS §6.4);
no source code, file paths, or usernames are sent to OSV.

Network note: this VM reaches the internet through an egress proxy, and
the sandbox's ``NO_PROXY`` contains a bare ``[::1]`` entry that httpx
cannot parse — so, like ``services/ssrf.py``, the client is built with
``trust_env=False`` and the proxy resolved explicitly. The OSV host is
validated (allow-list + post-DNS IP check) before every call, exactly as
for GitHub hosts.
"""

from __future__ import annotations

import json
import logging
import os
import re
import ssl
import time
from pathlib import Path

import httpx

from app.services.scanners import (
    RawFinding, ScannerResult, cvss_to_severity,
)
from app.services.ssrf import _ip_is_forbidden

logger = logging.getLogger(__name__)

OSV_API_URL = "https://api.osv.dev/v1/querybatch"
OSV_HOST = "api.osv.dev"
OSV_TIMEOUT_SECONDS = 30
OSV_MAX_BATCH = 100
OSV_RETRIES = 3


# ------------------------------------------------------------------ SBOM
def _clean_version(spec: str) -> str | None:
    """Best-effort exact version from a package.json range.

    ``^4.17.20`` -> ``4.17.20``; ``*`` / ``latest`` / ``x`` -> None
    (unresolvable without a lockfile; recorded, never guessed).
    """
    spec = (spec or "").strip()
    spec = re.sub(r"^(>=|<=|>|<|=|~|\^|v)", "", spec).strip()
    if re.fullmatch(r"\d+\.\d+\.\d+(-[0-9A-Za-z.-]+)?", spec):
        return spec
    return None


def parse_package_json(path: Path) -> tuple[dict[str, str], dict[str, str]]:
    """Return (dependencies, devDependencies) as name -> version-spec."""
    try:
        data = json.loads(path.read_text())
    except (json.JSONDecodeError, OSError):
        return {}, {}
    if not isinstance(data, dict):
        return {}, {}
    deps = data.get("dependencies") or {}
    dev = data.get("devDependencies") or {}
    return ({k: str(v) for k, v in deps.items() if isinstance(v, str)},
            {k: str(v) for k, v in dev.items() if isinstance(v, str)})


def parse_npm_lockfile(path: Path) -> dict[str, str]:
    """package-lock.json (v1/v2/v3) -> name -> exact version."""
    try:
        data = json.loads(path.read_text())
    except (json.JSONDecodeError, OSError):
        return {}
    out: dict[str, str] = {}
    packages = data.get("packages") or {}
    for key, val in packages.items():
        if isinstance(val, dict) and val.get("version"):
            name = key.removeprefix("node_modules/")
            if "/" in name and name.startswith("node_modules/"):
                continue
            if key.startswith("node_modules/") and "/" not in name:
                out[name] = str(val["version"])
            elif key.startswith("node_modules/"):
                # Scoped: node_modules/@scope/name
                out[name] = str(val["version"])
    legacy = data.get("dependencies") or {}
    for name, val in legacy.items():
        if isinstance(val, dict) and val.get("version") and name not in out:
            out[name] = str(val["version"])
    return out


def parse_yarn_lockfile(path: Path) -> dict[str, str]:
    """Best-effort yarn.lock parse: `"name@range":` header + `version "x"`.

    Yarn v1 only; if the file does not parse, returns {} and the caller
    falls back to package.json versions.
    """
    out: dict[str, str] = {}
    try:
        text = path.read_text()
    except OSError:
        return {}
    current: str | None = None
    for line in text.splitlines():
        header = re.match(r'^"?(@?[^"@\s]+)@[^"]*"?\s*:', line)
        if header and not line.startswith((" ", "\t")):
            current = header.group(1)
            continue
        m = re.match(r'^\s+version\s+"([^"]+)"', line)
        if m and current:
            out[current] = m.group(1)
            current = None
    return out


def parse_pnpm_lockfile(path: Path) -> dict[str, str]:
    """Best-effort pnpm-lock.yaml parse for `/name@version:` entries."""
    out: dict[str, str] = {}
    try:
        text = path.read_text()
    except OSError:
        return {}
    for m in re.finditer(r"^\s+/?(@?[\w.-]+(?:/[\w.-]+)?)@(\d+\.\d+\.\d+(?:-[\w.-]+)?)\s*:",
                         text, re.MULTILINE):
        out.setdefault(m.group(1), m.group(2))
    return out


def build_sbom(repo_root: Path, package_subdir: str | None = None) -> tuple[list[dict], list[str]]:
    """Build the SBOM. Returns (dependencies, notes).

    Each dependency: {name, version, is_direct, manifest_path}. Versions
    come from the lockfile when present; otherwise from package.json
    (range stripped to its base version). Unresolvable ranges are listed
    in notes and NOT queried (never guess a version).
    """
    root = repo_root / package_subdir if package_subdir else repo_root
    pkg_path = root / "package.json"
    deps, dev_deps = parse_package_json(pkg_path)
    lock_versions: dict[str, str] = {}
    lock_name = "package.json"
    for candidate, parser in (
            ("package-lock.json", parse_npm_lockfile),
            ("yarn.lock", parse_yarn_lockfile),
            ("pnpm-lock.yaml", parse_pnpm_lockfile)):
        p = root / candidate
        if p.is_file():
            lock_versions = parser(p)
            lock_name = candidate
            break
    notes: list[str] = []
    if lock_versions:
        notes.append(f"Lockfile {lock_name}: {len(lock_versions)} pinned versions")
    else:
        notes.append("No lockfile found; versions taken from package.json ranges")
    sbom: list[dict] = []
    for name, spec in {**deps, **dev_deps}.items():
        is_direct = name in deps
        version = lock_versions.get(name) or _clean_version(spec)
        if version is None:
            notes.append(f"Unresolvable version for {name} ({spec!r}) — not queried")
            continue
        sbom.append({"name": name, "version": version, "is_direct": is_direct,
                     "manifest_path": str(pkg_path.relative_to(repo_root))
                     if pkg_path.is_relative_to(repo_root) else "package.json"})
    # Transitive-only lockfile entries (not in package.json) are queried
    # too — they are real installed code (FR-16: direct AND transitive).
    for name, version in lock_versions.items():
        if name not in deps and name not in dev_deps:
            sbom.append({"name": name, "version": version, "is_direct": False,
                         "manifest_path": lock_name})
    return sbom, notes


# ------------------------------------------------------------------ OSV API
def _make_osv_client() -> httpx.Client:
    import socket
    import ipaddress

    try:
        infos = socket.getaddrinfo(OSV_HOST, 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise ConnectionError(f"Could not resolve {OSV_HOST}: {exc}") from exc
    for info in infos:
        ip = ipaddress.ip_address(info[4][0])
        if _ip_is_forbidden(ip):
            raise ConnectionError(f"{OSV_HOST} resolves to a forbidden address ({ip})")
    proxy_url = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY") or None
    return httpx.Client(timeout=OSV_TIMEOUT_SECONDS, trust_env=False,
                        proxy=proxy_url, verify=ssl.create_default_context())


def _query_batch(client: httpx.Client, queries: list[dict]) -> list[dict]:
    """One querybatch call with retries on 429/5xx/network errors."""
    last_exc: Exception | None = None
    for attempt in range(OSV_RETRIES):
        try:
            resp = client.post(OSV_API_URL, json={"queries": queries})
            if resp.status_code == 429 or resp.status_code >= 500:
                last_exc = RuntimeError(f"OSV API returned {resp.status_code}")
                time.sleep(2 ** attempt)
                continue
            resp.raise_for_status()
            return resp.json().get("results", [])
        except (httpx.HTTPError, RuntimeError) as exc:
            last_exc = exc
            time.sleep(2 ** attempt)
    raise ConnectionError(f"OSV API unreachable after {OSV_RETRIES} attempts: {last_exc}")


def cvss_v3_score(vector: str) -> float | None:
    """Compute a CVSS v3.1 base score from a vector string.

    The OSV API returns severity scores as vectors
    (``CVSS:3.1/AV:N/AC:L/...``), not numbers, so the base score must be
    computed (FIRST.org CVSS v3.1 specification formulas, roundup to 1
    decimal). Returns None for an unparseable vector.
    """
    try:
        parts = dict(p.split(":", 1) for p in str(vector).split("/") if ":" in p)
        av = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}[parts["AV"]]
        ac = {"L": 0.77, "H": 0.44}[parts["AC"]]
        scope_changed = parts.get("S") == "C"
        pr_table = {"N": 0.85, "L": 0.68 if scope_changed else 0.62,
                    "H": 0.5 if scope_changed else 0.27}
        pr = pr_table[parts["PR"]]
        ui = {"N": 0.85, "R": 0.62}[parts["UI"]]
        cia = {"N": 0.0, "L": 0.22, "H": 0.56}
        c, i, a = cia[parts["C"]], cia[parts["I"]], cia[parts["A"]]
        isc = 1.0 - (1 - c) * (1 - i) * (1 - a)
        exploitability = 8.22 * av * ac * pr * ui
        if not scope_changed:
            impact = 6.42 * isc
        else:
            impact = 7.52 * (isc - 0.029) - 3.25 * ((isc * 0.9731 - 0.02) ** 13)
        if impact <= 0:
            return 0.0
        import math
        raw = min(1.08 * (impact + exploitability), 10.0) if scope_changed \
            else min(impact + exploitability, 10.0)
        # CVSS v3.1 roundup: smallest 1-decimal value >= raw.
        return math.ceil((raw - 1e-9) * 10) / 10
    except (KeyError, ValueError, TypeError):
        return None


def _cvss_from_vuln(vuln: dict) -> float | None:
    for sev in vuln.get("severity", []) or []:
        if sev.get("type") == "CVSS_V3":
            score = sev.get("score")
            try:
                return float(score)
            except (TypeError, ValueError):
                computed = cvss_v3_score(str(score))
                if computed is not None:
                    return computed
    # GHSA advisories often carry only a CVSS_V4 vector and a textual
    # severity in database_specific — map that instead of guessing.
    db_specific = vuln.get("database_specific") or {}
    textual = str(db_specific.get("severity") or "").upper()
    mapped = {"CRITICAL": 9.0, "HIGH": 7.5, "MODERATE": 5.0, "LOW": 2.5}
    if textual in mapped:
        return mapped[textual]
    for sev in vuln.get("severity", []) or []:
        if sev.get("type") == "CVSS_V2":
            try:
                return float(sev.get("score"))
            except (TypeError, ValueError):
                continue
    return None


def _fixed_version(vuln: dict) -> str | None:
    for affected in vuln.get("affected", []) or []:
        for rng in affected.get("ranges", []) or []:
            for event in rng.get("events", []) or []:
                if "fixed" in event:
                    return str(event["fixed"])
    return None


def _has_public_exploit(vuln: dict) -> bool:
    for ref in vuln.get("references", []) or []:
        if ref.get("type") == "EXPLOIT":
            return True
        url = str(ref.get("url") or "").lower()
        if "exploit-db" in url or "exploit" in url and "github.com" in url and "poc" in url:
            return True
    return False


def _fetch_vuln_details(client: httpx.Client, vuln_ids: list[str]) -> dict[str, dict]:
    """Fetch full vulnerability objects (GET /v1/vulns/{id}).

    ``querybatch`` returns minimal entries (id + modified only — no
    severity, summary, aliases, or fixed version), so severity and fix
    data must come from the detail endpoint. A failed detail fetch leaves
    that vuln minimal (severity defaults to medium, noted in the finding
    raw_output) — never a fabricated CVSS.
    """
    details: dict[str, dict] = {}
    for vuln_id in sorted(set(vuln_ids)):
        last_exc: Exception | None = None
        for attempt in range(OSV_RETRIES):
            try:
                resp = client.get(f"https://api.osv.dev/v1/vulns/{vuln_id}")
                if resp.status_code == 429 or resp.status_code >= 500:
                    last_exc = RuntimeError(f"OSV detail returned {resp.status_code}")
                    time.sleep(2 ** attempt)
                    continue
                resp.raise_for_status()
                details[vuln_id] = resp.json()
                break
            except (httpx.HTTPError, RuntimeError) as exc:
                last_exc = exc
                time.sleep(2 ** attempt)
        if vuln_id not in details:
            logger.warning("OSV detail fetch failed for %s: %s", vuln_id, last_exc)
    return details


def normalise_osv_results(sbom: list[dict], results: list[dict],
                          details: dict[str, dict] | None = None) -> list[RawFinding]:
    """Pure normaliser — unit-tested against pinned sample OSV output.

    ``details`` maps vuln id -> full object from GET /v1/vulns/{id}; when
    absent for an id, the minimal querybatch entry is used as-is.
    """
    details = details or {}
    findings: list[RawFinding] = []
    for dep, result in zip(sbom, results):
        for vuln in result.get("vulns", []) or []:
            vuln_id = str(vuln.get("id", "OSV-UNKNOWN"))
            full = details.get(vuln_id) or vuln
            cvss = _cvss_from_vuln(full)
            severity = cvss_to_severity(cvss)
            summary = str(full.get("summary") or full.get("details") or vuln_id)[:500]
            fixed = _fixed_version(full)
            aliases = full.get("aliases") or []
            cve = next((a for a in aliases if str(a).startswith("CVE-")), vuln_id)
            db_specific = full.get("database_specific") or {}
            cwe_ids = db_specific.get("cwe_ids") or []
            cwe = str(cwe_ids[0]) if cwe_ids else None
            findings.append(RawFinding(
                scanner="osv", rule_id=vuln_id,
                title=f"{dep['name']} {dep['version']}: {summary}",
                description=(str(full.get("details") or summary)[:2000]),
                severity=severity, category="dependency",
                file_path=dep.get("manifest_path", "package.json"),
                evidence_type="dependency",
                snippet=f"{dep['name']}@{dep['version']} — fixed in {fixed or 'no fixed version published'}",
                raw_output={"vuln": full, "package": dep,
                            "detail_fetched": vuln_id in details},
                package_name=dep["name"], package_version=dep["version"],
                fixed_version=fixed, vuln_id=vuln_id, cvss=cvss,
                cwe=cwe,
                extra={"has_public_exploit": _has_public_exploit(full),
                       "aliases": aliases, "cve": cve},
            ))
    return findings


def run_osv(repo_root: Path, *, package_subdir: str | None = None) -> ScannerResult:
    """Build the SBOM and query OSV. An unreachable OSV API is a scanner
    failure (status 'failed', scan goes partial) — dependency results are
    'unknown', never silently zero (SRS A-02 / FR-19)."""
    started = time.monotonic()
    sbom, notes = build_sbom(repo_root, package_subdir)
    if not sbom:
        return ScannerResult(engine="osv", version="api.osv.dev/v1",
                             status="completed", findings=[],
                             duration_seconds=time.monotonic() - started,
                             notes="; ".join(notes) or "No dependencies found",
                             dependencies=[])
    queries = [{"package": {"name": d["name"], "ecosystem": "npm"},
                "version": d["version"]} for d in sbom]
    try:
        client = _make_osv_client()
    except Exception as exc:
        return ScannerResult(engine="osv", version="api.osv.dev/v1",
                             status="failed", error=f"OSV host validation failed: {exc}",
                             duration_seconds=time.monotonic() - started,
                             dependencies=sbom)
    all_results: list[dict] = []
    vuln_ids: list[str] = []
    try:
        with client:
            for i in range(0, len(queries), OSV_MAX_BATCH):
                batch = _query_batch(client, queries[i:i + OSV_MAX_BATCH])
                all_results.extend(batch)
                for entry in batch:
                    for vuln in entry.get("vulns", []) or []:
                        vuln_ids.append(str(vuln.get("id")))
            details = _fetch_vuln_details(client, vuln_ids)
    except Exception as exc:
        return ScannerResult(engine="osv", version="api.osv.dev/v1",
                             status="failed", error=str(exc)[:500],
                             duration_seconds=time.monotonic() - started,
                             dependencies=sbom)
    findings = normalise_osv_results(sbom, all_results, details)
    return ScannerResult(engine="osv", version="api.osv.dev/v1",
                         status="completed", findings=findings,
                         duration_seconds=time.monotonic() - started,
                         notes="; ".join(notes),
                         dependencies=sbom)
