"""Intake validation tests — SRS FR-08–FR-11, THREAT_MODEL §5.1–§5.3.

Unit tests hit the validators directly; API tests go through the real
endpoints with mocked GitHub/clone boundaries where noted.
"""

import io
import stat
import zipfile
from pathlib import Path

import pytest

from app.services import ssrf
from app.services.archive import validate_zip_archive, ArchiveValidationError
from app.services.ssrf import SSRFError, validate_github_repo_url


# ------------------------------------------------------------- URL / SSRF
def test_valid_github_url():
    assert validate_github_repo_url("https://github.com/octocat/hello-world") == ("octocat", "hello-world")
    assert validate_github_repo_url("https://github.com/octocat/hello-world.git") == ("octocat", "hello-world")
    assert validate_github_repo_url("https://www.github.com/octocat/hello-world/") == ("octocat", "hello-world")


def test_non_github_host_rejected():
    for bad in [
        "https://gitlab.com/octocat/hello-world",
        "https://github.com.evil.com/octocat/hello-world",
        "https://evilgithub.com/octocat/hello-world",
    ]:
        with pytest.raises(SSRFError):
            validate_github_repo_url(bad)


def test_http_scheme_rejected():
    with pytest.raises(SSRFError):
        validate_github_repo_url("http://github.com/octocat/hello-world")


def test_ssrf_localhost_rejected():
    for bad in [
        "http://localhost/admin",
        "https://localhost:8000/x",
        "http://127.0.0.1:5432/",
        "http://169.254.169.254/latest/meta-data/",
        "http://10.0.0.5/",
        "http://192.168.1.1/",
    ]:
        with pytest.raises(SSRFError):
            validate_github_repo_url(bad)


def test_ssrf_private_ip_after_dns(monkeypatch):
    """C-SSRF-2: even an allow-listed host is rejected if DNS resolves it
    to a private address (simulates a poisoned / sandbox resolver)."""
    import socket

    def fake_getaddrinfo(host, port, *a, **k):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.1.2.3", port))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    with pytest.raises(SSRFError, match="forbidden address"):
        ssrf.validate_host("github.com")


def test_redirect_to_non_allowlisted_host_rejected(monkeypatch):
    """C-SSRF-2: a redirect chain leaving the allow-list is refused."""
    import httpx

    class FakeResp:
        def __init__(self, status, location=None):
            self.status_code = status
            self.headers = {"location": location} if location else {}
            self.content = b"{}"

        @property
        def is_redirect(self):
            return self.status_code in (301, 302, 303, 307, 308)

        def raise_for_status(self):
            pass

        def json(self):
            return {}

    calls = {"n": 0}

    class FakeClient:
        def __init__(self, *a, **k):
            pass

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get(self, url, headers=None):
            calls["n"] += 1
            if calls["n"] == 1:
                return FakeResp(302, location="https://evil.example.com/steal")
            return FakeResp(200)

    monkeypatch.setattr(ssrf, "_make_client", lambda host=None: FakeClient())
    monkeypatch.setattr(ssrf.socket, "getaddrinfo",
                        lambda h, p, *a, **k: [(2, 1, 6, "", ("140.82.114.4", p))])
    with pytest.raises(SSRFError):
        ssrf.safe_get_json("https://api.github.com/repos/octocat/hello-world")


# ------------------------------------------------------------- ZIP helpers
def _make_zip(tmp_path: Path, entries: dict, symlink: str | None = None) -> Path:
    p = tmp_path / "test.zip"
    with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
        if symlink:
            info = zipfile.ZipInfo(symlink)
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(info, "/etc/passwd")
    return p


def test_valid_zip_passes_validation(tmp_path):
    p = _make_zip(tmp_path, {"package.json": b'{"name":"x"}', "src/index.js": b"console.log(1)"})
    assert validate_zip_archive(p)


def test_zip_slip_dotdot_rejected(tmp_path):
    p = _make_zip(tmp_path, {"../evil.txt": b"x", "package.json": b"{}"})
    with pytest.raises(ArchiveValidationError, match="escapes"):
        validate_zip_archive(p)


def test_zip_absolute_path_rejected(tmp_path):
    p = _make_zip(tmp_path, {"/etc/evil.txt": b"x"})
    with pytest.raises(ArchiveValidationError, match="absolute"):
        validate_zip_archive(p)


def test_zip_symlink_rejected(tmp_path):
    p = _make_zip(tmp_path, {"package.json": b"{}"}, symlink="link")
    with pytest.raises(ArchiveValidationError, match="symlink"):
        validate_zip_archive(p)


def test_zip_bomb_ratio_rejected(tmp_path):
    # 1 MB of zeros compresses to ~1 KB -> ratio ~1000:1 > 100:1 limit.
    p = _make_zip(tmp_path, {"big.txt": b"\x00" * (1024 * 1024)})
    with pytest.raises(ArchiveValidationError, match="compression ratio"):
        validate_zip_archive(p)


def test_zip_too_many_entries_rejected(tmp_path):
    p = tmp_path / "many.zip"
    with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as zf:
        for i in range(10_001):
            zf.writestr(f"f{i}.txt", b"")
    with pytest.raises(ArchiveValidationError, match="entries"):
        validate_zip_archive(p)


def test_zip_not_a_zip_rejected(tmp_path):
    p = tmp_path / "notzip.zip"
    p.write_bytes(b"this is not a zip file at all")
    with pytest.raises(ArchiveValidationError, match="not a valid ZIP"):
        validate_zip_archive(p)


# ------------------------------------------------------------- API: upload
def _zip_bytes(entries: dict) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


def test_upload_non_node_zip_fails_with_exact_message(client, authed_user):
    org = authed_user["org_id"]
    data = _zip_bytes({"README.md": b"# hello", "main.py": b"print(1)"})
    r = client.post(f"/api/v1/organizations/{org}/repositories",
                    files={"file": ("repo.zip", data, "application/zip")},
                    headers=authed_user["headers"])
    assert r.status_code == 201, r.text
    repo_id = r.json()["id"]
    r = client.post(f"/api/v1/repositories/{repo_id}/scans", headers=authed_user["headers"])
    assert r.status_code == 201, r.text
    scan = r.json()
    assert scan["status"] == "failed"
    assert scan["error_message"] == "No package.json found — only Node.js/React projects are supported in v1.0"


def test_upload_zip_slip_rejected_before_extraction(client, authed_user):
    org = authed_user["org_id"]
    data = _zip_bytes({"../evil.txt": b"x", "package.json": b"{}"})
    r = client.post(f"/api/v1/organizations/{org}/repositories",
                    files={"file": ("evil.zip", data, "application/zip")},
                    headers=authed_user["headers"])
    assert r.status_code == 400
    assert "escapes" in r.json()["detail"]


def test_upload_oversized_rejected(client, authed_user, monkeypatch):
    from app.config import settings
    monkeypatch.setattr(settings, "MAX_UPLOAD_MB", 0)  # any non-empty upload exceeds
    org = authed_user["org_id"]
    data = _zip_bytes({"package.json": b"{}"})
    r = client.post(f"/api/v1/organizations/{org}/repositories",
                    files={"file": ("big.zip", data, "application/zip")},
                    headers=authed_user["headers"])
    assert r.status_code == 413


def test_upload_non_zip_rejected(client, authed_user):
    org = authed_user["org_id"]
    r = client.post(f"/api/v1/organizations/{org}/repositories",
                    files={"file": ("repo.txt", b"hello", "text/plain")},
                    headers=authed_user["headers"])
    assert r.status_code == 400


def test_bad_repo_url_rejected(client, authed_user):
    org = authed_user["org_id"]
    r = client.post(f"/api/v1/organizations/{org}/repositories",
                    json={"url": "https://gitlab.com/foo/bar"},
                    headers=authed_user["headers"])
    assert r.status_code == 400


def test_repo_url_missing_rejected(client, authed_user):
    org = authed_user["org_id"]
    r = client.post(f"/api/v1/organizations/{org}/repositories",
                    json={}, headers=authed_user["headers"])
    assert r.status_code == 422
