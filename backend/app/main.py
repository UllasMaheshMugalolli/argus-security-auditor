"""Argus backend — FastAPI application.

Provides REST endpoints for inspecting and triggering scans.
"""

from __future__ import annotations

import datetime
import logging
import os
import shutil
import subprocess
import sys
import tempfile
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from fastapi import Depends, FastAPI, HTTPException, WebSocket, WebSocketDisconnect
import psycopg
from backend.app.websocket import manager as ws_manager

logger = logging.getLogger("argus.api")

# ---------------------------------------------------------------------------
# Ensure project root is on sys.path so cli.* imports resolve when running
# from within the Docker container (workdir=/app).
# ---------------------------------------------------------------------------
_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

try:
    from dotenv import load_dotenv
    load_dotenv(os.path.join(_PROJECT_ROOT, ".env"))
except ImportError:
    pass

from backend.app.database import ensure_schema, get_db
from backend.app.schemas import (
    AnalysisListResponse,
    AnalysisSummaryResponse,
    AnalyzeRequest,
    FindingListResponse,
    FindingResponse,
    FixListResponse,
    FixRequest,
    FixSummaryResponse,
    HealthResponse,
    ScanCreateRequest,
    ScanListResponse,
    ScanResponse,
    VerificationListResponse,
    VerificationResponse,
    VerificationSummaryResponse,
    VerifyRequest,
)
from cli.db import (
    get_analysis_for_finding,
    get_scan,
    insert_finding,
    insert_scan,
    insert_scan_artifact,
    list_analyses_for_scan,
    list_artifacts_for_scan,
    list_findings,
    list_scans,
    update_scan_commit_sha,
    upsert_repository,
    upsert_rule,
)
from cli.models import ScanResult
from cli.scanner import normalize_findings, parse_semgrep_json, run_semgrep


# ---------------------------------------------------------------------------
# Lifespan — run schema migration + cleanup on startup
# ---------------------------------------------------------------------------

@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncGenerator:
    # Install token redaction filter globally
    from agents.token_redactor import install_redaction_filter
    install_redaction_filter()

    ensure_schema()

    # Run orphaned temp-directory cleanup on startup (backstop for crashes)
    if os.environ.get("CLEANUP_ON_STARTUP", "true").lower() in ("true", "1", "yes"):
        try:
            from agents.cleanup import cleanup_orphaned_clones
            deleted = cleanup_orphaned_clones(max_age_seconds=3600)
            if deleted:
                logger.info("Startup cleanup: removed %d orphaned temp dirs", len(deleted))
        except Exception as exc:
            logger.warning("Startup cleanup failed (non-fatal): %s", exc)

    yield


# ---------------------------------------------------------------------------
# App
# ---------------------------------------------------------------------------

app = FastAPI(
    title="Argus — AI-Assisted Security Auditor",
    description="AI-powered vulnerability scanner with LLM reasoning, exploit verification, and auto-remediation.",
    version="0.5.0",
    lifespan=lifespan,
)

# CORS — allow dashboard to call API from any origin
from fastapi.middleware.cors import CORSMiddleware

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Serve dashboard static files
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse

_DASHBOARD_DIR = os.path.join(_PROJECT_ROOT, "dashboard")
if os.path.isdir(_DASHBOARD_DIR):
    app.mount("/dashboard/static", StaticFiles(directory=_DASHBOARD_DIR), name="dashboard_static")


@app.get("/dashboard", include_in_schema=False)
def serve_dashboard():
    """Serve the Argus dashboard SPA."""
    index = os.path.join(_DASHBOARD_DIR, "index.html")
    if os.path.isfile(index):
        return FileResponse(index, media_type="text/html")
    from fastapi.responses import PlainTextResponse
    return PlainTextResponse("Dashboard not found. Place index.html in /dashboard/", status_code=404)


@app.websocket("/ws/live-stream")
async def websocket_live_stream(websocket: WebSocket):
    """WebSocket endpoint for real-time live event and reasoning trace streaming."""
    await ws_manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        ws_manager.disconnect(websocket)


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.get("/health", response_model=HealthResponse, tags=["meta"])
async def health():
    """Liveness probe."""
    return {"status": "ok"}


@app.get("/scans", response_model=ScanListResponse, tags=["scans"])
def get_scans(db: psycopg.Connection = Depends(get_db)):
    """List all scans, most recent first."""
    rows = list_scans(db)
    return {"scans": rows, "count": len(rows)}


@app.get("/scans/{scan_id}", response_model=ScanResponse, tags=["scans"])
def get_scan_detail(scan_id: int, db: psycopg.Connection = Depends(get_db)):
    """Get details for a single scan."""
    row = get_scan(db, scan_id)
    if not row:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")
    return row


@app.delete("/scans/{scan_id}", status_code=200, tags=["scans"])
def delete_scan_route(scan_id: int, db: psycopg.Connection = Depends(get_db)):
    """Delete a scan, its database records, storage artifacts, and associated cloned directories."""
    scan = get_scan(db, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")

    # 1. Delete associated storage artifacts
    try:
        from agents.storage import get_storage
        storage = get_storage()
        artifacts = list_artifacts_for_scan(db, scan_id)
        for art in artifacts:
            try:
                storage.delete(art["storage_key"])
            except Exception as exc:
                logger.warning("Could not delete artifact storage key %s: %s", art.get("storage_key"), exc)
    except Exception as exc:
        logger.warning("Artifact storage cleanup error: %s", exc)

    # 2. Delete scan from database (cascades to findings, analyses, verifications, fixes, artifacts)
    from cli.db import delete_scan
    success = delete_scan(db, scan_id)
    if not success:
        raise HTTPException(status_code=500, detail=f"Failed to delete scan {scan_id}")

    # 3. Clean up any orphaned temp clone directories
    try:
        from agents.cleanup import cleanup_orphaned_clones
        cleanup_orphaned_clones(max_age_seconds=0)
    except Exception as exc:
        logger.warning("Temp cleanup error during scan deletion: %s", exc)

    # 4. Broadcast deletion event over WebSocket
    ws_manager.broadcast_sync("scan", {
        "event": "scan_deleted",
        "scan_id": scan_id,
    })

    return {"status": "deleted", "scan_id": scan_id}



@app.get(
    "/scans/{scan_id}/findings",
    response_model=FindingListResponse,
    tags=["findings"],
)
def get_scan_findings(scan_id: int, db: psycopg.Connection = Depends(get_db)):
    """List all findings for a scan."""
    scan = get_scan(db, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")
    rows = list_findings(db, scan_id)
    return {"findings": rows, "count": len(rows)}


@app.post("/scans", response_model=ScanResponse, status_code=201, tags=["scans"])
def create_scan(body: ScanCreateRequest, db: psycopg.Connection = Depends(get_db)):
    """Trigger a new Semgrep scan.

    This runs Semgrep synchronously (suitable for dev / small repos).
    For production workloads a Celery/Redis worker queue would be used.

    Remote repos are cloned to an ephemeral temp directory that is
    **always** cleaned up in a ``finally`` block — even on errors.
    Relevant artifacts are uploaded to object storage after analysis.
    """
    started_at = datetime.datetime.now(datetime.timezone.utc)
    target_path = body.repo_path
    temp_clone_dir: str | None = None  # Track for cleanup
    is_remote = (
        body.repo_path.startswith("http://")
        or body.repo_path.startswith("https://")
        or body.repo_path.startswith("git@")
    )

    ws_manager.broadcast_sync("scan", {
        "event": "scan_started",
        "repo_path": body.repo_path,
    })

    try:
        # ── Clone to ephemeral temp dir (if remote) ─────────────────────
        if is_remote:
            import re
            from agents.token_redactor import scrub_url

            temp_clone_dir = tempfile.mkdtemp(prefix="argus_scan_")
            folder_name = re.sub(
                r'[^a-zA-Z0-9_-]', '_',
                body.repo_path.split('/')[-1].replace('.git', ''),
            )
            target_path = os.path.join(temp_clone_dir, folder_name)

            logger.info(
                "Cloning %s to ephemeral dir %s",
                scrub_url(body.repo_path),
                temp_clone_dir,
            )
            clone_cmd = ["git", "clone", "--depth", "1", body.repo_path, target_path]
            res = subprocess.run(
                clone_cmd, capture_output=True, text=True, timeout=120,
            )
            if res.returncode != 0:
                # Scrub any tokens from stderr before surfacing
                safe_err = scrub_url(res.stderr) if res.stderr else "unknown error"
                ws_manager.broadcast_sync("scan", {
                    "event": "scan_failed",
                    "repo_path": body.repo_path,
                    "error": f"Git clone failed: {safe_err}",
                })
                raise HTTPException(
                    status_code=400,
                    detail=f"Failed to clone repository: {safe_err}",
                )

            # Capture commit SHA
            sha_result = subprocess.run(
                ["git", "rev-parse", "HEAD"],
                cwd=target_path, capture_output=True, text=True, timeout=10,
            )
            commit_sha = sha_result.stdout.strip() if sha_result.returncode == 0 else "HEAD"
        else:
            commit_sha = "local"

        # ── Run Semgrep ─────────────────────────────────────────────────
        try:
            raw = run_semgrep(target_path, rules_dir=body.rules_dir)
        except (FileNotFoundError, RuntimeError) as exc:
            ws_manager.broadcast_sync("scan", {
                "event": "scan_failed",
                "repo_path": body.repo_path,
                "error": str(exc),
            })
            raise HTTPException(status_code=400, detail=str(exc))

        parsed = parse_semgrep_json(raw)
        findings = normalize_findings(parsed)

        scan_result = ScanResult(
            repo_path=body.repo_path, started_at=started_at, findings=findings
        )
        scan_result.finalize()

        # ── Persist to DB ───────────────────────────────────────────────
        repo_id = upsert_repository(db, body.repo_path)
        scan_id = insert_scan(
            db, repo_id, scan_result.started_at, scan_result.finished_at,
            scan_result.total_findings,
        )

        if is_remote and commit_sha != "local":
            update_scan_commit_sha(db, scan_id, commit_sha)

        for f in findings:
            rule_db_id = upsert_rule(db, f.check_id, f.severity)
            insert_finding(
                db,
                scan_id=scan_id,
                rule_db_id=rule_db_id,
                file_path=f.path,
                start_line=f.start_line,
                end_line=f.end_line,
                message=f.message,
                severity=f.severity,
                snippet=f.snippet,
            )

        # ── Upload finding artifacts to storage ─────────────────────────
        try:
            from agents.storage import (
                build_scan_storage_prefix,
                get_storage,
                package_finding_artifacts,
            )

            storage = get_storage()
            prefix = build_scan_storage_prefix(
                body.repo_path, commit_sha, scan_id,
            )

            # Upload scan metadata
            scan_meta = {
                "scan_id": scan_id,
                "repo_path": body.repo_path,
                "commit_sha": commit_sha,
                "started_at": str(scan_result.started_at),
                "finished_at": str(scan_result.finished_at),
                "total_findings": scan_result.total_findings,
            }
            meta_key = prefix + "metadata.json"
            meta_data = storage.upload_json(meta_key, scan_meta)
            insert_scan_artifact(
                db, scan_id, None, "scan_metadata",
                meta_key, len(meta_data) if isinstance(meta_data, bytes) else 0,
            )

            # Upload per-finding artifacts (source context + metadata)
            for f in findings:
                finding_dict = f.as_dict()
                artifacts = package_finding_artifacts(target_path, finding_dict)
                for artifact_name, artifact_data in artifacts.items():
                    key = prefix + f"findings/{f.check_id}/{artifact_name}"
                    storage.upload(key, artifact_data)
                    # DB tracking is best-effort for artifacts
                    try:
                        insert_scan_artifact(
                            db, scan_id, None, "finding_context",
                            key, len(artifact_data),
                        )
                    except Exception:
                        pass

            logger.info(
                "Uploaded artifacts for scan %d to storage prefix: %s",
                scan_id, prefix,
            )
        except Exception as exc:
            # Storage upload failure should NOT fail the scan
            logger.warning(
                "Failed to upload scan artifacts (non-fatal): %s", exc
            )

        ws_manager.broadcast_sync("scan", {
            "event": "scan_completed",
            "scan_id": scan_id,
            "repo_path": body.repo_path,
            "total_findings": scan_result.total_findings,
        })

        return {
            "id": scan_id,
            "repo_path": body.repo_path,
            "started_at": scan_result.started_at,
            "finished_at": scan_result.finished_at,
            "total_findings": scan_result.total_findings,
        }

    finally:
        # ── ALWAYS clean up ephemeral clone directory ───────────────────
        if temp_clone_dir and os.path.exists(temp_clone_dir):
            try:
                shutil.rmtree(temp_clone_dir, ignore_errors=True)
                logger.info("Cleaned up temp clone dir: %s", temp_clone_dir)
            except Exception as exc:
                logger.warning(
                    "Failed to clean up temp dir %s: %s", temp_clone_dir, exc
                )


# ---------------------------------------------------------------------------
# Phase 2: Analysis routes
# ---------------------------------------------------------------------------

@app.post(
    "/scans/{scan_id}/analyze",
    response_model=AnalysisSummaryResponse,
    tags=["analysis"],
)
def analyze_scan_findings(
    scan_id: int,
    body: AnalyzeRequest = AnalyzeRequest(),
    db: psycopg.Connection = Depends(get_db),
):
    """Trigger LLM analysis on all findings for a scan.

    Uses the mock provider by default. Set ``provider`` in the request
    body to ``groq``, ``gemini``, or ``ollama`` to use a real LLM.
    """
    scan = get_scan(db, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")

    import os
    from agents.analyzer import analyze_scan as run_analysis
    from cli.db import normalize_database_url

    db_url = normalize_database_url(
        os.environ.get("DATABASE_URL", "postgresql://argus:argus@localhost:5432/argus")
    )

    provider_name = body.provider if (body.provider and body.provider != "mock") else os.environ.get("MODEL_PROVIDER", "groq")

    summary = run_analysis(
        scan_id=scan_id,
        database_url=db_url,
        provider_name=provider_name,
    )

    ws_manager.broadcast_sync("analysis", {
        "event": "analysis_completed",
        "scan_id": scan_id,
        "provider": summary.provider,
        "total_analyzed": summary.total_analyzed,
        "true_positives": summary.true_positives,
        "false_positives": summary.false_positives,
        "avg_score": summary.avg_score,
    })

    return {
        "scan_id": summary.scan_id,
        "total_findings": summary.total_findings,
        "total_analyzed": summary.total_analyzed,
        "true_positives": summary.true_positives,
        "false_positives": summary.false_positives,
        "avg_score": summary.avg_score,
        "provider": summary.provider,
    }


@app.get(
    "/scans/{scan_id}/analyses",
    response_model=AnalysisListResponse,
    tags=["analysis"],
)
def get_scan_analyses(
    scan_id: int, db: psycopg.Connection = Depends(get_db)
):
    """List all analysis results for findings in a scan."""
    scan = get_scan(db, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")
    rows = list_analyses_for_scan(db, scan_id)
    return {"analyses": rows, "count": len(rows)}


@app.get(
    "/findings/{finding_id}/analysis",
    response_model=AnalysisListResponse,
    tags=["analysis"],
)
def get_finding_analysis(
    finding_id: int, db: psycopg.Connection = Depends(get_db)
):
    """Get analysis results for a specific finding."""
    rows = get_analysis_for_finding(db, finding_id)
    if not rows:
        raise HTTPException(
            status_code=404,
            detail=f"No analysis found for finding {finding_id}",
        )
    return {"analyses": rows, "count": len(rows)}


# ---------------------------------------------------------------------------
# Phase 3: Verification routes
# ---------------------------------------------------------------------------

@app.post(
    "/scans/{scan_id}/verify",
    response_model=VerificationSummaryResponse,
    tags=["verification"],
)
def verify_scan_findings(
    scan_id: int,
    body: VerifyRequest = VerifyRequest(),
    db: psycopg.Connection = Depends(get_db),
):
    """Trigger exploit verification on high-plausibility findings for a scan."""
    scan = get_scan(db, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")

    import os
    import re
    from agents.verifier import verify_scan as run_verification
    from cli.db import normalize_database_url

    db_url = normalize_database_url(
        os.environ.get("DATABASE_URL", "postgresql://argus:argus@localhost:5432/argus")
    )

    provider_name = body.provider if (body.provider and body.provider != "mock") else os.environ.get("MODEL_PROVIDER", "groq")

    target_repo = scan.get("repo_path", "")
    temp_verif_dir: str | None = None

    try:
        if target_repo.startswith("http://") or target_repo.startswith("https://") or target_repo.startswith("git@"):
            from agents.token_redactor import scrub_url

            temp_verif_dir = tempfile.mkdtemp(prefix="argus_scan_")
            folder_name = re.sub(r'[^a-zA-Z0-9_-]', '_', target_repo.split('/')[-1].replace('.git', ''))
            local_repo = os.path.join(temp_verif_dir, folder_name)

            res = subprocess.run(
                ["git", "clone", "--depth", "1", target_repo, local_repo],
                capture_output=True, text=True, timeout=120,
            )
            if res.returncode != 0:
                safe_err = scrub_url(res.stderr) if res.stderr else "unknown error"
                raise HTTPException(
                    status_code=400,
                    detail=f"Failed to clone repository for verification: {safe_err}",
                )
            target_repo = local_repo

        summary = run_verification(
            scan_id=scan_id,
            database_url=db_url,
            provider_name=provider_name,
            min_score=body.min_score,
            use_docker=body.use_docker,
            repo_base_path=target_repo,
        )

        ws_manager.broadcast_sync("verification", {
            "event": "verification_completed",
            "scan_id": scan_id,
            "candidates": summary.candidates_verified,
            "confirmed": summary.confirmed_count,
            "failed": summary.failed_count,
            "errors": summary.error_count,
            "provider": summary.provider,
        })

        return {
            "scan_id": summary.scan_id,
            "total_findings": summary.total_findings,
            "candidates_verified": summary.candidates_verified,
            "confirmed": summary.confirmed_count,
            "confirmed_count": summary.confirmed_count,
            "failed_count": summary.failed_count,
            "error_count": summary.error_count,
            "provider": summary.provider,
        }
    finally:
        if temp_verif_dir and os.path.exists(temp_verif_dir):
            shutil.rmtree(temp_verif_dir, ignore_errors=True)
            logger.info("Cleaned up temp verif dir: %s", temp_verif_dir)


@app.get(
    "/scans/{scan_id}/verifications",
    response_model=VerificationListResponse,
    tags=["verification"],
)
def get_scan_verifications(
    scan_id: int, db: psycopg.Connection = Depends(get_db)
):
    """List all verification results for findings in a scan."""
    scan = get_scan(db, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")

    from cli.db import list_verifications_for_scan
    rows = list_verifications_for_scan(db, scan_id)
    return {"verifications": rows, "count": len(rows)}


@app.get(
    "/findings/{finding_id}/verification",
    response_model=VerificationListResponse,
    tags=["verification"],
)
def get_finding_verification(
    finding_id: int, db: psycopg.Connection = Depends(get_db)
):
    """Get verification result for a specific finding."""
    from cli.db import get_verification_for_finding
    rows = get_verification_for_finding(db, finding_id)
    if not rows:
        raise HTTPException(
            status_code=404,
            detail=f"No verification found for finding {finding_id}",
        )
    return {"verifications": rows, "count": len(rows)}


# ---------------------------------------------------------------------------
# Phase 4: Fix routes
# ---------------------------------------------------------------------------

@app.post(
    "/scans/{scan_id}/fix",
    response_model=FixSummaryResponse,
    tags=["fix"],
)
def fix_scan_findings(
    scan_id: int,
    body: FixRequest = FixRequest(),
    db: psycopg.Connection = Depends(get_db),
):
    """Generate and apply fixes for high-plausibility findings."""
    scan = get_scan(db, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")

    import re
    from agents.fixer import fix_scan as run_fix
    from cli.db import normalize_database_url

    db_url = normalize_database_url(
        os.environ.get("DATABASE_URL", "postgresql://argus:argus@localhost:5432/argus")
    )

    provider_name = body.provider if (body.provider and body.provider != "mock") else os.environ.get("MODEL_PROVIDER", "groq")

    target_repo = body.repo_path or scan.get("repo_path", "")
    temp_fix_dir: str | None = None

    try:
        if target_repo.startswith("http://") or target_repo.startswith("https://") or target_repo.startswith("git@"):
            from agents.token_redactor import scrub_url

            temp_fix_dir = tempfile.mkdtemp(prefix="argus_scan_")
            folder_name = re.sub(r'[^a-zA-Z0-9_-]', '_', target_repo.split('/')[-1].replace('.git', ''))
            local_repo = os.path.join(temp_fix_dir, folder_name)

            res = subprocess.run(
                ["git", "clone", target_repo, local_repo],
                capture_output=True, text=True, timeout=120,
            )
            if res.returncode != 0:
                safe_err = scrub_url(res.stderr) if res.stderr else "unknown error"
                raise HTTPException(
                    status_code=400,
                    detail=f"Failed to clone repository for fix: {safe_err}",
                )
            target_repo = local_repo

        summary = run_fix(
            scan_id=scan_id,
            database_url=db_url,
            provider_name=provider_name,
            repo_path=target_repo,
            min_score=body.min_score,
            push=body.push,
            run_tests=body.run_tests,
        )

        return {
            "scan_id": summary.scan_id,
            "total_findings": summary.total_findings,
            "candidates": summary.candidates,
            "fixes_applied": summary.fixes_applied,
            "fixes_pushed": summary.fixes_pushed,
            "prs_opened": summary.prs_opened,
            "errors": summary.errors,
            "provider": summary.provider,
        }
    finally:
        if temp_fix_dir and os.path.exists(temp_fix_dir):
            shutil.rmtree(temp_fix_dir, ignore_errors=True)
            logger.info("Cleaned up temp fix dir: %s", temp_fix_dir)


@app.get(
    "/scans/{scan_id}/fixes",
    response_model=FixListResponse,
    tags=["fix"],
)
def get_scan_fixes(
    scan_id: int, db: psycopg.Connection = Depends(get_db)
):
    """List all fix patches for findings in a scan."""
    scan = get_scan(db, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")

    from cli.db import list_fixes_for_scan
    rows = list_fixes_for_scan(db, scan_id)
    return {"fixes": rows, "count": len(rows)}


@app.get(
    "/findings/{finding_id}/fix",
    response_model=FixListResponse,
    tags=["fix"],
)
def get_finding_fix(
    finding_id: int, db: psycopg.Connection = Depends(get_db)
):
    """Get fix patches for a specific finding."""
    from cli.db import get_fix_for_finding
    rows = get_fix_for_finding(db, finding_id)
    if not rows:
        raise HTTPException(
            status_code=404,
            detail=f"No fix found for finding {finding_id}",
        )
    return {"fixes": rows, "count": len(rows)}


@app.get(
    "/findings/{finding_id}/context",
    tags=["findings"],
)
def get_finding_code_context(
    finding_id: int, db: psycopg.Connection = Depends(get_db)
):
    """Return tree-sitter code context surrounding a finding."""
    with db.cursor() as cur:
        cur.execute(
            "SELECT file_path, start_line, snippet FROM findings WHERE id = %s",
            (finding_id,),
        )
        row = cur.fetchone()

    if not row:
        raise HTTPException(status_code=404, detail=f"Finding {finding_id} not found")

    from agents.context_extractor import extract_context
    ctx = extract_context(row["file_path"], row["start_line"])
    return {
        "finding_id": finding_id,
        "file_path": ctx.file_path,
        "target_line": ctx.target_line,
        "raw_lines": ctx.raw_lines,
        "enclosing_function": ctx.enclosing_function,
        "function_body": ctx.function_body,
        "imports": ctx.imports,
        "callers": ctx.callers,
    }


# ---------------------------------------------------------------------------
# Artifact access routes
# ---------------------------------------------------------------------------

@app.get(
    "/scans/{scan_id}/artifacts",
    tags=["artifacts"],
)
def get_scan_artifact_list(
    scan_id: int, db: psycopg.Connection = Depends(get_db)
):
    """List all stored artifacts for a scan."""
    scan = get_scan(db, scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found")
    rows = list_artifacts_for_scan(db, scan_id)
    return {"artifacts": rows, "count": len(rows)}


@app.get(
    "/artifacts/{artifact_id}/url",
    tags=["artifacts"],
)
def get_artifact_signed_url(
    artifact_id: int, db: psycopg.Connection = Depends(get_db)
):
    """Generate a short-lived signed URL for downloading an artifact.

    The URL expires after 1 hour (3600 seconds).
    """
    with db.cursor() as cur:
        cur.execute(
            "SELECT storage_key, status FROM scan_artifacts WHERE id = %s",
            (artifact_id,),
        )
        row = cur.fetchone()

    if not row:
        raise HTTPException(status_code=404, detail=f"Artifact {artifact_id} not found")
    if row["status"] != "active":
        raise HTTPException(status_code=410, detail="Artifact has expired")

    try:
        from agents.storage import get_storage
        storage = get_storage()
        url = storage.generate_signed_url(row["storage_key"], expiry_seconds=3600)
        return {"artifact_id": artifact_id, "url": url, "expires_in": 3600}
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Artifact file not found in storage")
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Failed to generate signed URL: {exc}")
