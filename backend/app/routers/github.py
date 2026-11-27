"""GitHub integration router — FR-09 private-repo picker.

GET /github/repos lists the repositories the user's linked GitHub account
can access, using the Fernet-encrypted OAuth token stored at rest. The
token is never returned to the client.
"""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.orm import Session

from app.db import get_db
from app.deps import get_current_user
from app.models.auth import GithubOAuthAccount, User
from app.security import decrypt_value
from app.services.github_client import GithubUnavailable, list_user_repos

router = APIRouter(prefix="/github", tags=["github"])


@router.get("/repos")
def list_github_repos(db: Session = Depends(get_db), user: User = Depends(get_current_user)):
    account = db.query(GithubOAuthAccount).filter(GithubOAuthAccount.user_id == user.id).first()
    if account is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="No GitHub account is linked. Sign in with GitHub or connect it via /auth/github first.")
    try:
        token = decrypt_value(account.encrypted_token)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail=str(exc))
    try:
        repos = list_user_repos(token)
    except GithubUnavailable as exc:
        raise HTTPException(status_code=status.HTTP_502_BAD_GATEWAY, detail=str(exc))
    return {"total": len(repos), "items": repos}
