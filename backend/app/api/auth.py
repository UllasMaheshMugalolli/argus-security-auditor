"""GitHub OAuth authentication routes for Stage 0 onboarding.

Flow:
  GET /auth/github          → redirect to GitHub OAuth authorize URL
  GET /auth/github/callback → exchange code for token, upsert user
"""

from __future__ import annotations

import os
import logging
from typing import Optional

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import RedirectResponse
import psycopg

from backend.app.database import get_db
from backend.app.repositories.user_repository import upsert_user

logger = logging.getLogger("argus.auth")
router = APIRouter(prefix="/auth", tags=["auth"])

_GITHUB_AUTHORIZE_URL = "https://github.com/login/oauth/authorize"
_GITHUB_TOKEN_URL = "https://github.com/login/oauth/access_token"
_GITHUB_USER_URL = "https://api.github.com/user"


@router.get("/github")
def github_login():
    """Redirect user to GitHub OAuth authorization page."""
    client_id = os.environ.get("GITHUB_CLIENT_ID", "")
    if not client_id:
        raise HTTPException(status_code=500, detail="GITHUB_CLIENT_ID not configured")

    redirect_uri = os.environ.get("GITHUB_REDIRECT_URI", "")
    scope = "read:user"

    params = f"client_id={client_id}&scope={scope}"
    if redirect_uri:
        params += f"&redirect_uri={redirect_uri}"

    return RedirectResponse(url=f"{_GITHUB_AUTHORIZE_URL}?{params}")


@router.get("/github/callback")
def github_callback(
    code: str = Query(...),
    db: psycopg.Connection = Depends(get_db),
):
    """Exchange GitHub OAuth code for access token and create/find user."""
    client_id = os.environ.get("GITHUB_CLIENT_ID", "")
    client_secret = os.environ.get("GITHUB_CLIENT_SECRET", "")

    if not client_id or not client_secret:
        raise HTTPException(status_code=500, detail="GitHub OAuth not configured")

    # Exchange code for token
    try:
        resp = httpx.post(
            _GITHUB_TOKEN_URL,
            data={
                "client_id": client_id,
                "client_secret": client_secret,
                "code": code,
            },
            headers={"Accept": "application/json"},
            timeout=10.0,
        )
        token_data = resp.json()
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"GitHub token exchange failed: {exc}")

    access_token = token_data.get("access_token")
    if not access_token:
        error = token_data.get("error_description", token_data.get("error", "unknown"))
        raise HTTPException(status_code=400, detail=f"GitHub OAuth failed: {error}")

    # Fetch user profile
    try:
        user_resp = httpx.get(
            _GITHUB_USER_URL,
            headers={
                "Authorization": f"Bearer {access_token}",
                "Accept": "application/json",
            },
            timeout=10.0,
        )
        user_data = user_resp.json()
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Failed to fetch GitHub user: {exc}")

    github_user_id = user_data.get("id")
    login = user_data.get("login", "unknown")

    if not github_user_id:
        raise HTTPException(status_code=400, detail="Could not retrieve GitHub user ID")

    # Upsert user in DB
    user = upsert_user(db, github_user_id=github_user_id, login=login)

    logger.info("User authenticated: %s (github_id=%d)", login, github_user_id)

    return {
        "status": "authenticated",
        "user": user,
        "github_login": login,
        "access_token": access_token,  # Client stores this for subsequent API calls
    }


@router.get("/me")
def get_current_user(
    db: psycopg.Connection = Depends(get_db),
    authorization: Optional[str] = None,
):
    """Return current user info (placeholder — requires session/JWT in production)."""
    return {"status": "ok", "message": "Implement JWT/session-based auth for production"}
