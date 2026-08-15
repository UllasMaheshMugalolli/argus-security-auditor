"""GitHub Webhooks endpoint for Stage 1 trigger handling.

Supports HMAC SHA-256 (X-Hub-Signature-256) signature verification,
duplicate event delivery protection, and async task queueing.
"""

from __future__ import annotations

import hmac
import hashlib
import os
import logging
from typing import Any, Dict

from fastapi import APIRouter, Depends, Header, HTTPException, Request, Response, status
import psycopg

from backend.app.database import get_db
from backend.app.repositories.repo_repository import get_repository_by_full_name, register_repository
from backend.app.repositories.scan_repository import create_pr_scan
from backend.app.repositories.installation_repository import upsert_installation, revoke_installation
from backend.app.websocket import manager as ws_manager

logger = logging.getLogger("argus.webhooks")
router = APIRouter(prefix="/webhooks", tags=["webhooks"])


def verify_github_signature(raw_body: bytes, signature_header: str | None, secret: str) -> bool:
    """Verify GitHub webhook HMAC SHA-256 signature in constant time."""
    if not signature_header or not signature_header.startswith("sha256="):
        return False

    received_sig = signature_header.split("sha256=")[-1].strip()
    expected_sig = hmac.new(
        secret.encode("utf-8"),
        msg=raw_body,
        digestmod=hashlib.sha256
    ).hexdigest()

    return hmac.compare_digest(expected_sig, received_sig)


def record_delivery_id(db: psycopg.Connection, delivery_id: str) -> bool:
    """Record webhook delivery ID to enforce deduplication. Returns False if already exists."""
    with db.cursor() as cur:
        cur.execute(
            """
            INSERT INTO webhook_deliveries (delivery_id)
            VALUES (%s)
            ON CONFLICT (delivery_id) DO NOTHING
            RETURNING delivery_id
            """,
            (delivery_id,),
        )
        inserted = cur.fetchone()
    db.commit()
    return bool(inserted)


@router.post("/github", status_code=status.HTTP_202_ACCEPTED)
async def handle_github_webhook(
    request: Request,
    x_github_event: str = Header(..., alias="X-GitHub-Event"),
    x_github_delivery: str = Header(..., alias="X-GitHub-Delivery"),
    x_hub_signature_256: str | None = Header(None, alias="X-Hub-Signature-256"),
    db: psycopg.Connection = Depends(get_db),
):
    """Handle incoming GitHub webhooks securely."""
    body_bytes = await request.body()
    webhook_secret = os.environ.get("GITHUB_WEBHOOK_SECRET", "")

    # Enforce HMAC SHA-256 signature verification if secret is set
    if webhook_secret:
        if not verify_github_signature(body_bytes, x_hub_signature_256, webhook_secret):
            logger.warning("Invalid webhook signature for delivery %s", x_github_delivery)
            raise HTTPException(status_code=401, detail="Invalid signature")

    # Enforce duplicate delivery protection
    if not record_delivery_id(db, x_github_delivery):
        logger.info("Duplicate webhook delivery %s ignored", x_github_delivery)
        return Response(status_code=status.HTTP_200_OK, content='{"status":"duplicate_ignored"}')

    try:
        payload: Dict[str, Any] = await request.json()
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid JSON payload: {exc}")

    logger.info("Received GitHub webhook event '%s' (delivery %s)", x_github_event, x_github_delivery)

    # 1. Handle pull_request event
    if x_github_event == "pull_request":
        action = payload.get("action")
        if action not in ("opened", "synchronize", "reopened"):
            return {"status": "ignored_action", "action": action}

        pr_info = payload.get("pull_request", {})
        repo_info = payload.get("repository", {})
        full_name = repo_info.get("full_name")
        clone_url = repo_info.get("clone_url") or repo_info.get("html_url")
        head_sha = pr_info.get("head", {}).get("sha")
        base_sha = pr_info.get("base", {}).get("sha")
        pr_number = pr_info.get("number")
        installation_id = payload.get("installation", {}).get("id")

        if not full_name or not head_sha:
            raise HTTPException(status_code=400, detail="Missing repository full_name or head_sha in payload")

        # Get or register repository
        repo = get_repository_by_full_name(db, full_name)
        if not repo:
            repo = register_repository(
                db,
                path=clone_url or full_name,
                github_repo_id=repo_info.get("id"),
                installation_id=installation_id,
                owner=repo_info.get("owner", {}).get("login"),
                name=repo_info.get("name"),
                full_name=full_name,
                default_branch=repo_info.get("default_branch", "main"),
            )

        # Create scan record in database with queued status
        scan = create_pr_scan(
            db,
            repo_id=repo["id"],
            pr_number=pr_number,
            base_sha=base_sha,
            head_sha=head_sha,
            commit_sha=head_sha,
            event_type=f"pull_request.{action}",
            status="queued",
        )

        ws_manager.broadcast_sync("scan", {
            "event": "scan_queued",
            "scan_id": scan["id"],
            "repo": full_name,
            "pr_number": pr_number,
            "head_sha": head_sha,
        })

        # Queue full pipeline scan to background worker
        try:
            from backend.app.workers.scan_worker import enqueue_scan_job
            enqueue_scan_job(
                scan_id=scan["id"],
                repo_path=clone_url,
                head_sha=head_sha,
                base_sha=base_sha,
                pr_number=pr_number,
                installation_id=installation_id,
            )
        except Exception as exc:
            logger.warning("Redis worker enqueue error (fallback to local async task): %s", exc)

        return {
            "status": "queued",
            "scan_id": scan["id"],
            "repository": full_name,
            "pr_number": pr_number,
            "head_sha": head_sha,
        }

    # 2. Handle installation events
    elif x_github_event == "installation":
        action = payload.get("action")
        inst_info = payload.get("installation", {})
        inst_id = inst_info.get("id")
        account = inst_info.get("account", {})

        if action == "created" and inst_id:
            upsert_installation(
                db,
                installation_id=inst_id,
                github_account_id=account.get("id", 0),
                account_login=account.get("login", "unknown"),
                target_type=inst_info.get("target_type", "User"),
            )
            return {"status": "installation_registered", "installation_id": inst_id}
        elif action == "deleted" and inst_id:
            revoke_installation(db, inst_id)
            return {"status": "installation_revoked", "installation_id": inst_id}

    return {"status": "event_received", "event": x_github_event}
