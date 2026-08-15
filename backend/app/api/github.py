"""GitHub App management routes — repo listing, selection, installation info."""

from __future__ import annotations

import os
import logging
from typing import Optional

import httpx
from fastapi import APIRouter, Depends, HTTPException
import psycopg

from backend.app.database import get_db
from backend.app.repositories.installation_repository import get_installation
from backend.app.repositories.repo_repository import (
    register_repository,
    list_installation_repositories,
)

logger = logging.getLogger("argus.github")
router = APIRouter(prefix="/github", tags=["github"])


def _get_installation_token(installation_id: int) -> str:
    """Generate a short-lived installation access token via the GitHub App JWT."""
    try:
        from agents.github_app import get_auth_token
        return get_auth_token()
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Could not generate installation token: {exc}")


@router.get("/installations/{installation_id}/repos")
def list_available_repos(
    installation_id: int,
    db: psycopg.Connection = Depends(get_db),
):
    """List repositories accessible to a GitHub App installation.

    Fetches from GitHub API using a short-lived installation token,
    then returns the list so the user can select which to enable.
    """
    inst = get_installation(db, installation_id)
    if not inst:
        raise HTTPException(status_code=404, detail=f"Installation {installation_id} not found or revoked")

    token = _get_installation_token(installation_id)

    try:
        resp = httpx.get(
            "https://api.github.com/installation/repositories",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
            },
            params={"per_page": 100},
            timeout=10.0,
        )
        data = resp.json()
    except Exception as exc:
        raise HTTPException(status_code=502, detail=f"Failed to fetch repos from GitHub: {exc}")

    repos = []
    for r in data.get("repositories", []):
        repos.append({
            "github_repo_id": r.get("id"),
            "full_name": r.get("full_name"),
            "name": r.get("name"),
            "owner": r.get("owner", {}).get("login"),
            "default_branch": r.get("default_branch", "main"),
            "private": r.get("private", False),
            "clone_url": r.get("clone_url"),
        })

    return {"installation_id": installation_id, "repositories": repos, "count": len(repos)}


@router.post("/installations/{installation_id}/repos/enable")
def enable_repositories(
    installation_id: int,
    body: dict,
    db: psycopg.Connection = Depends(get_db),
):
    """Enable selected repositories for Argus scanning.

    Expects: {"repos": [{"full_name": "owner/repo", "github_repo_id": 123, ...}]}
    """
    inst = get_installation(db, installation_id)
    if not inst:
        raise HTTPException(status_code=404, detail=f"Installation {installation_id} not found")

    repos_to_enable = body.get("repos", [])
    enabled = []

    for r in repos_to_enable:
        full_name = r.get("full_name", "")
        if not full_name:
            continue

        repo = register_repository(
            db,
            path=r.get("clone_url", full_name),
            github_repo_id=r.get("github_repo_id"),
            installation_id=installation_id,
            owner=r.get("owner"),
            name=r.get("name"),
            full_name=full_name,
            default_branch=r.get("default_branch", "main"),
            enabled=True,
        )
        enabled.append(repo)

    return {"status": "ok", "enabled_count": len(enabled), "repositories": enabled}


@router.get("/installations/{installation_id}/repos/connected")
def list_connected_repos(
    installation_id: int,
    db: psycopg.Connection = Depends(get_db),
):
    """List repositories already connected to Argus for this installation."""
    repos = list_installation_repositories(db, installation_id)
    return {"installation_id": installation_id, "repositories": repos, "count": len(repos)}
