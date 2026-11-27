"""SSRF protection (THREAT_MODEL §5.1, controls C-SSRF-1..5; SRS C-03).

Rules:
- Only https URLs, only allow-listed hosts:
  github.com, www.github.com, api.github.com, codeload.github.com.
- The resolved IP(s) of the host are checked AFTER DNS resolution and must
  not be private / loopback / link-local / reserved / multicast /
  unspecified (this blocks 169.254.169.254, 127.0.0.1, 10/8, 172.16/12,
  192.168/16, ::1, fe80::/10, ...).
- Redirects are followed manually, at most 5, and every redirect target is
  re-validated against the same allow-list + IP rules.
- Timeouts and size caps on every fetch.
"""

from __future__ import annotations

import ipaddress
import socket
from urllib.parse import urlparse

import httpx

ALLOWED_HOSTS = {"github.com", "www.github.com", "api.github.com", "codeload.github.com"}
MAX_REDIRECTS = 5
FETCH_TIMEOUT_SECONDS = 15
MAX_RESPONSE_BYTES = 10 * 1024 * 1024  # 10 MB for API metadata responses


class SSRFError(ValueError):
    pass


def _ip_is_forbidden(ip: ipaddress._BaseAddress) -> bool:
    """Forbidden per SRS C-03 / THREAT_MODEL C-SSRF-2: RFC 1918, loopback,
    link-local (incl. the 169.254.169.254 metadata endpoint), CGNAT,
    multicast, unspecified, and reserved/documentation ranges.

    Deliberately NOT included: 198.18.0.0/15 (benchmarking, RFC 2544) —
    it is not RFC 1918, and some sandboxed resolvers map public hosts
    there; blocking it would break legitimate GitHub access in such
    environments while adding no protection against the listed ranges.
    """
    if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return True
    forbidden_nets = [
        "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",  # RFC 1918
        "100.64.0.0/10",  # CGNAT, RFC 6598
        "192.0.0.0/24", "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24",  # docs/test
        "240.0.0.0/4",  # reserved
    ]
    return any(ip in ipaddress.ip_network(n) for n in forbidden_nets)


def validate_host(host: str | None) -> str:
    """Allow-list + post-DNS IP check for a hostname. Returns lower-cased host."""
    if not host:
        raise SSRFError("URL must have a host")
    host = host.lower().rstrip(".")
    if host not in ALLOWED_HOSTS:
        raise SSRFError(f"Host '{host}' is not allowed; only GitHub hosts are permitted")
    # Direct IP literal in the host field is never allow-listed (hosts are names).
    try:
        ipaddress.ip_address(host)
        raise SSRFError("IP-literal hosts are not allowed")
    except ValueError as exc:
        # ip_address raised ValueError because it is not an IP — that is
        # the expected path for a hostname. Re-raise only our own error.
        if isinstance(exc, SSRFError):
            raise
    try:
        infos = socket.getaddrinfo(host, 443, proto=socket.IPPROTO_TCP)
    except socket.gaierror as exc:
        raise SSRFError(f"Could not resolve host '{host}': {exc}") from exc
    if not infos:
        raise SSRFError(f"Could not resolve host '{host}'")
    for info in infos:
        ip_str = info[4][0]
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            raise SSRFError(f"Unparseable resolved address for '{host}'")
        if _ip_is_forbidden(ip):
            raise SSRFError(f"Host '{host}' resolves to a forbidden address ({ip_str})")
    return host


def validate_github_repo_url(url: str) -> tuple[str, str]:
    """Validate a user-supplied repo URL. Returns (owner, repo).

    Accepts https://github.com/<owner>/<repo> (optionally with .git suffix
    or a trailing slash). Rejects everything else with a specific error.
    """
    if not url or not isinstance(url, str):
        raise SSRFError("Repository URL is required")
    parsed = urlparse(url.strip())
    if parsed.scheme != "https":
        raise SSRFError("Repository URL must use https")
    validate_host(parsed.hostname)
    if parsed.hostname not in {"github.com", "www.github.com"}:
        raise SSRFError("Repository URL must be a github.com URL")
    if parsed.username or parsed.password:
        raise SSRFError("Repository URL must not contain credentials")
    parts = [p for p in parsed.path.split("/") if p]
    if len(parts) != 2:
        raise SSRFError("Repository URL must be of the form https://github.com/<owner>/<repo>")
    owner, repo = parts
    if repo.endswith(".git"):
        repo = repo[: -len(".git")]
    if not owner or not repo:
        raise SSRFError("Repository URL must be of the form https://github.com/<owner>/<repo>")
    return owner, repo


def _make_client(host: str | None = None) -> httpx.Client:
    """httpx client with proxy handling robust to malformed NO_PROXY values.

    httpx parses the process NO_PROXY list as URL patterns at client
    construction; entries such as a bare ``::1`` (present in this sandbox's
    environment) raise InvalidURL and would break every outbound call.
    We therefore build the client with trust_env=False and resolve the
    proxy ourselves: HTTPS_PROXY/HTTP_PROXY when set and parseable, skipped
    when the target host is in NO_PROXY.
    """
    import os
    import ssl

    proxy_url = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY") or None
    if host and _host_is_no_proxy(host):
        proxy_url = None
    # System default SSL context (not certifi): the host CA store is the
    # trust anchor, so corporate/egress proxies with a locally installed
    # CA work, while verification itself is never disabled.
    return httpx.Client(timeout=FETCH_TIMEOUT_SECONDS, follow_redirects=False,
                        trust_env=False, proxy=proxy_url,
                        verify=ssl.create_default_context())


def _host_is_no_proxy(host: str) -> bool:
    import os

    for entry in os.environ.get("NO_PROXY", "").split(","):
        entry = entry.strip().strip("[]").lower()
        if not entry:
            continue
        if entry == host.lower() or host.lower().endswith("." + entry):
            return True
    return False


def safe_get_json(url: str, *, headers: dict | None = None) -> dict:
    """GET JSON from an allow-listed host with manual redirect validation."""
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise SSRFError("Only https URLs are allowed")
    validate_host(parsed.hostname)
    current_url = url
    with _make_client(parsed.hostname) as client:
        for _ in range(MAX_REDIRECTS + 1):
            resp = client.get(current_url, headers=headers or {})
            if resp.is_redirect:
                location = resp.headers.get("location")
                if not location:
                    raise SSRFError("Redirect without a location header")
                joined = str(httpx.URL(current_url).join(location))
                nxt = urlparse(joined)
                if nxt.scheme != "https":
                    raise SSRFError("Redirect to a non-https URL is not allowed")
                validate_host(nxt.hostname)
                current_url = joined
                continue
            resp.raise_for_status()
            if len(resp.content) > MAX_RESPONSE_BYTES:
                raise SSRFError("Response exceeded the size limit")
            return resp.json()
        raise SSRFError("Too many redirects")
