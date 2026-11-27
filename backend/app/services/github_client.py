"""GitHub API client (FR-08, FR-09; THREAT_MODEL §5.7 C-API-4/5).

All calls go through services.ssrf.safe_get_json (allow-list + DNS/IP
validation + redirect validation). Responses are validated for shape;
a failed validation is treated as "unknown", never as "no vulnerability"
/ "public". Live GitHub access requires network; failures raise
GithubUnavailable (HTTP 502 at the API layer).
"""

from __future__ import annotations

import httpx

from app.services.ssrf import safe_get_json

GITHUB_API = "https://api.github.com"


class GithubUnavailable(Exception):
    pass


def check_repo_public(owner: str, repo: str) -> dict:
    """Return {exists, is_public, default_branch} for a repo.

    Uses the unauthenticated public API endpoint (no token needed for
    public repos). A 404 means "does not exist OR is private" — the caller
    reports it that way and never distinguishes the two.
    """
    url = f"{GITHUB_API}/repos/{owner}/{repo}"
    try:
        data = safe_get_json(url, headers={"Accept": "application/vnd.github+json"})
    except httpx.HTTPStatusError as exc:
        if exc.response.status_code == 404:
            return {"exists": False, "is_public": False, "default_branch": "main"}
        raise GithubUnavailable(f"GitHub API returned {exc.response.status_code}") from exc
    except Exception as exc:  # network / SSRF / timeout
        raise GithubUnavailable(f"GitHub API could not be reached: {exc}") from exc
    if not isinstance(data, dict) or "private" not in data:
        raise GithubUnavailable("GitHub API returned an unexpected response")
    return {
        "exists": True,
        "is_public": not data["private"],
        "default_branch": data.get("default_branch") or "main",
    }


def get_authenticated_user(access_token: str) -> dict:
    """GET /user with a user OAuth token. Returns the GitHub user object."""
    try:
        data = safe_get_json(
            f"{GITHUB_API}/user",
            headers={"Accept": "application/vnd.github+json", "Authorization": f"Bearer {access_token}"},
        )
    except httpx.HTTPStatusError as exc:
        raise GithubUnavailable(f"GitHub API returned {exc.response.status_code}") from exc
    except Exception as exc:
        raise GithubUnavailable(f"GitHub API could not be reached: {exc}") from exc
    if not isinstance(data, dict) or "id" not in data:
        raise GithubUnavailable("GitHub API returned an unexpected response")
    return data


def list_user_repos(access_token: str) -> list[dict]:
    """List repositories the OAuth user can access (FR-09 picker)."""
    try:
        data = safe_get_json(
            f"{GITHUB_API}/user/repos?per_page=100&sort=updated",
            headers={"Accept": "application/vnd.github+json", "Authorization": f"Bearer {access_token}"},
        )
    except httpx.HTTPStatusError as exc:
        raise GithubUnavailable(f"GitHub API returned {exc.response.status_code}") from exc
    except Exception as exc:
        raise GithubUnavailable(f"GitHub API could not be reached: {exc}") from exc
    if not isinstance(data, list):
        raise GithubUnavailable("GitHub API returned an unexpected response")
    return [
        {
            "full_name": r.get("full_name"),
            "name": r.get("name"),
            "owner": (r.get("owner") or {}).get("login"),
            "private": r.get("private"),
            "html_url": r.get("html_url"),
            "default_branch": r.get("default_branch"),
        }
        for r in data
        if isinstance(r, dict)
    ]
