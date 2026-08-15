"""Scan worker module — end-to-end background pipeline.

Chains: clone → static scan → LLM analysis → sandbox verify → fix → delivery.
Each stage updates scan status in DB and broadcasts WebSocket events.
"""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
import tempfile
from typing import Optional

from agents.git_ops import fetch_and_checkout_head_sha
from agents.token_redactor import scrub_url
from backend.app.repositories.finding_repository import calculate_fingerprint
from backend.app.repositories.scan_repository import update_scan_status
from backend.app.workers.queue import enqueue_task
from backend.app.websocket import manager as ws_manager
from cli.db import (
    get_connection,
    get_scan,
    insert_finding,
    normalize_database_url,
    upsert_rule,
)
from cli.scanner import (
    filter_findings_to_diff,
    get_pr_changed_files,
    normalize_findings,
    parse_semgrep_json,
    run_semgrep,
)

logger = logging.getLogger("argus.scan_worker")


def _db_url() -> str:
    return normalize_database_url(
        os.environ.get("DATABASE_URL", "postgresql://argus:argus@localhost:5432/argus")
    )


# ---------------------------------------------------------------------------
# Full pipeline task
# ---------------------------------------------------------------------------

def execute_scan_task(
    scan_id: int,
    repo_path: str,
    head_sha: Optional[str] = None,
    base_sha: Optional[str] = None,
    pr_number: Optional[int] = None,
    installation_id: Optional[int] = None,
):
    """Background task: full PR-scoped scan pipeline.

    Stages executed in order:
      1. Clone & checkout PR HEAD SHA
      2. Semgrep static analysis (diff-scoped if base_sha provided)
      3. LLM reasoning analysis
      4. Sandbox exploit verification
      5. Fix generation (test-gated)
      6. GitHub delivery (Check Run + PR comment)
    """
    conn = get_connection(_db_url())
    scan_dir = os.path.join(tempfile.gettempdir(), "argus", f"scan_{scan_id}")
    os.makedirs(scan_dir, exist_ok=True)

    target_dir = os.path.join(scan_dir, "repo")
    is_remote = repo_path.startswith("http://") or repo_path.startswith("https://") or repo_path.startswith("git@")
    provider_name = os.environ.get("MODEL_PROVIDER", "groq")

    try:
        # ── Stage 1: Clone ───────────────────────────────────────────
        update_scan_status(conn, scan_id, status="cloning")
        ws_manager.broadcast_sync("scan", {"event": "scan_cloning", "scan_id": scan_id})

        if is_remote:
            logger.info("Cloning %s → %s", scrub_url(repo_path), target_dir)
            res = subprocess.run(
                ["git", "clone", "--depth", "50", repo_path, target_dir],
                capture_output=True, text=True, timeout=120,
            )
            if res.returncode != 0:
                err = scrub_url(res.stderr) if res.stderr else "Clone failed"
                update_scan_status(conn, scan_id, status="failed", finished=True)
                ws_manager.broadcast_sync("scan", {"event": "scan_failed", "scan_id": scan_id, "error": err})
                return

            if head_sha:
                fetch_and_checkout_head_sha(target_dir, head_sha)
        else:
            target_dir = repo_path

        # ── Stage 2: Static analysis ─────────────────────────────────
        update_scan_status(conn, scan_id, status="static_analysis")
        ws_manager.broadcast_sync("scan", {"event": "scan_static_analysis", "scan_id": scan_id})

        try:
            raw = run_semgrep(target_dir)
        except RuntimeError as exc:
            update_scan_status(conn, scan_id, status="failed", finished=True)
            ws_manager.broadcast_sync("scan", {"event": "scan_failed", "scan_id": scan_id, "error": str(exc)})
            return

        parsed = parse_semgrep_json(raw)
        findings = normalize_findings(parsed)

        # Diff-scope filtering
        if base_sha and head_sha and is_remote:
            changed = get_pr_changed_files(target_dir, base_sha, head_sha)
            findings = filter_findings_to_diff(findings, changed)

        # Store findings
        scan_row = get_scan(conn, scan_id)
        repo_id = scan_row.get("repo_id", 1) if scan_row else 1

        for f in findings:
            rule_db_id = upsert_rule(conn, f.check_id, f.severity)
            fingerprint = calculate_fingerprint(
                repo_id=repo_id, file_path=f.path, rule_id=f.check_id,
                normalized_code=f.snippet, start_line=f.start_line,
            )
            insert_finding(
                conn, scan_id=scan_id, rule_db_id=rule_db_id,
                file_path=f.path, start_line=f.start_line, end_line=f.end_line,
                message=f.message, severity=f.severity, snippet=f.snippet,
            )

        update_scan_status(conn, scan_id, status="reasoning", total_findings=len(findings))
        ws_manager.broadcast_sync("scan", {
            "event": "scan_findings_stored", "scan_id": scan_id,
            "total_findings": len(findings),
        })

        if not findings:
            update_scan_status(conn, scan_id, status="completed", total_findings=0, finished=True)
            ws_manager.broadcast_sync("scan", {"event": "scan_completed", "scan_id": scan_id, "total_findings": 0})
            _deliver_results(conn, scan_id, repo_path, head_sha, pr_number, installation_id)
            return

        # ── Stage 3: LLM analysis ────────────────────────────────────
        try:
            from agents.analyzer import analyze_scan as run_analysis
            run_analysis(
                scan_id=scan_id, database_url=_db_url(),
                provider_name=provider_name, repo_base_path=target_dir,
            )
            update_scan_status(conn, scan_id, status="verification")
            ws_manager.broadcast_sync("scan", {"event": "scan_analysis_done", "scan_id": scan_id})
        except Exception as exc:
            logger.warning("LLM analysis failed (non-fatal): %s", exc)
            update_scan_status(conn, scan_id, status="verification")

        # ── Stage 4: Sandbox verification ────────────────────────────
        try:
            from agents.verifier import verify_scan as run_verification
            run_verification(
                scan_id=scan_id, database_url=_db_url(),
                provider_name=provider_name, min_score=0.6,
                use_docker=True, repo_base_path=target_dir,
            )
            update_scan_status(conn, scan_id, status="fix_generation")
            ws_manager.broadcast_sync("scan", {"event": "scan_verification_done", "scan_id": scan_id})
        except Exception as exc:
            logger.warning("Verification failed (non-fatal): %s", exc)
            update_scan_status(conn, scan_id, status="fix_generation")

        # ── Stage 5: Fix generation ──────────────────────────────────
        try:
            from agents.fixer import fix_scan as run_fix
            run_fix(
                scan_id=scan_id, database_url=_db_url(),
                provider_name=provider_name, repo_path=target_dir,
                min_score=0.6, push=False, run_tests=True,
            )
            update_scan_status(conn, scan_id, status="delivery")
            ws_manager.broadcast_sync("scan", {"event": "scan_fix_done", "scan_id": scan_id})
        except Exception as exc:
            logger.warning("Fix generation failed (non-fatal): %s", exc)
            update_scan_status(conn, scan_id, status="delivery")

        # ── Stage 6: Delivery ────────────────────────────────────────
        _deliver_results(conn, scan_id, repo_path, head_sha, pr_number, installation_id)

        update_scan_status(conn, scan_id, status="completed", total_findings=len(findings), finished=True)
        ws_manager.broadcast_sync("scan", {
            "event": "scan_completed", "scan_id": scan_id, "total_findings": len(findings),
        })

    except Exception as exc:
        logger.error("Scan worker error for scan %d: %s", scan_id, exc)
        update_scan_status(conn, scan_id, status="failed", finished=True)
        ws_manager.broadcast_sync("scan", {"event": "scan_failed", "scan_id": scan_id, "error": str(exc)})
    finally:
        conn.close()
        if is_remote and os.path.exists(scan_dir):
            shutil.rmtree(scan_dir, ignore_errors=True)


# ---------------------------------------------------------------------------
# Delivery helper
# ---------------------------------------------------------------------------

def _deliver_results(
    conn,
    scan_id: int,
    repo_path: str,
    head_sha: Optional[str],
    pr_number: Optional[int],
    installation_id: Optional[int],
):
    """Post GitHub Check Run + PR comment if GitHub context is available."""
    if not head_sha or not pr_number:
        return

    # Try to get GitHub token
    try:
        from agents.github_app import get_auth_token
        token = get_auth_token()
    except Exception:
        token = os.environ.get("GITHUB_TOKEN", "")

    if not token:
        return

    # Parse owner/repo
    from agents.git_ops import parse_github_repo
    info = parse_github_repo(repo_path)
    if not info:
        return
    owner, repo_name = info

    # Gather stats
    from cli.db import list_findings, list_analyses_for_scan, list_verifications_for_scan
    findings_rows = list_findings(conn, scan_id)
    analyses = list_analyses_for_scan(conn, scan_id)
    verifications = list_verifications_for_scan(conn, scan_id)

    total = len(findings_rows)
    plausible = sum(1 for a in analyses if a.get("is_true_positive"))
    confirmed = sum(1 for v in verifications if v.get("status") in ("CONFIRMED", "EXPLOIT_CONFIRMED"))
    inconclusive = sum(1 for v in verifications if v.get("status") in ("INCONCLUSIVE", "TIMEOUT"))

    from backend.app.services.delivery_service import (
        build_scan_summary_comment,
        create_check_run,
        post_pr_comment,
        update_check_run,
        build_check_run_summary,
    )

    # Check Run
    check_id = create_check_run(token, owner, repo_name, head_sha)
    if check_id:
        summary_text, conclusion = build_check_run_summary(total, plausible, confirmed, inconclusive)
        update_check_run(
            token, owner, repo_name, check_id,
            status="completed", conclusion=conclusion,
            summary=summary_text,
        )

    # PR Comment
    comment = build_scan_summary_comment(
        total_candidates=total,
        plausible_count=plausible,
        confirmed_count=confirmed,
        inconclusive_count=inconclusive,
    )
    post_pr_comment(token, owner, repo_name, pr_number, comment)


# ---------------------------------------------------------------------------
# Queue interface
# ---------------------------------------------------------------------------

def enqueue_scan_job(
    scan_id: int,
    repo_path: str,
    head_sha: Optional[str] = None,
    base_sha: Optional[str] = None,
    pr_number: Optional[int] = None,
    installation_id: Optional[int] = None,
) -> bool:
    """Enqueue a full pipeline scan job to background worker queue."""
    return enqueue_task(
        execute_scan_task, scan_id, repo_path,
        head_sha, base_sha, pr_number, installation_id,
    )
