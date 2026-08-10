"""Verification pipeline orchestrator for Phase 3.

Filters findings by LLM plausibility score, generates PoC scripts via
poc_generator, executes them in sandbox/runner, and persists proof to DB.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from typing import Optional

_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from agents.context_extractor import extract_context
from agents.models import AnalysisResult
from agents.poc_generator import generate_poc
from cli.db import (
    get_analysis_for_finding,
    get_connection,
    init_schema,
    insert_verification_result,
    list_findings,
)
from cli.models import Finding
from sandbox.runner import execute_poc_in_sandbox, VerificationResult


@dataclass
class VerificationSummary:
    """Summary statistics for an exploit verification run."""

    scan_id: int
    total_findings: int
    candidates_verified: int
    confirmed_count: int
    failed_count: int
    error_count: int
    provider: str


def verify_scan(
    scan_id: int,
    database_url: str,
    provider_name: str = "mock",
    min_score: float = 0.6,
    use_docker: bool = False,
    repo_base_path: Optional[str] = None,
) -> VerificationSummary:
    """Run exploit verification on high-plausibility findings for a scan.

    Parameters
    ----------
    scan_id:
        Scan ID whose findings to verify.
    database_url:
        Postgres connection string.
    provider_name:
        LLM provider for PoC generation ("groq", "gemini", "ollama", "mock").
    min_score:
        Minimum LLM plausibility score to trigger PoC execution (0.0 to 1.0).
    use_docker:
        Whether to attempt running PoCs in Docker containers.
    repo_base_path:
        Base path for relative file locations.

    Returns
    -------
    VerificationSummary
    """
    conn = get_connection(database_url)
    init_schema(conn)

    base = repo_base_path or os.getcwd()
    findings_rows = list_findings(conn, scan_id)

    if not findings_rows:
        conn.close()
        return VerificationSummary(
            scan_id=scan_id,
            total_findings=0,
            candidates_verified=0,
            confirmed_count=0,
            failed_count=0,
            error_count=0,
            provider=provider_name,
        )

    candidates_count = 0
    confirmed = 0
    failed = 0
    errors = 0

    for row in findings_rows:
        finding_id = row["id"]
        try:
            # 1. Fetch latest analysis result for finding
            analyses = get_analysis_for_finding(conn, finding_id)
            if not analyses:
                # If finding hasn't been analyzed by LLM yet, construct a synthetic score so verification can still run
                analysis = AnalysisResult(
                    plausibility_score=0.85 if row.get("severity") == "ERROR" else 0.7,
                    is_true_positive=True,
                    explanation="Unanalyzed finding",
                )
            else:
                latest = analyses[0]
                analysis = AnalysisResult(
                    plausibility_score=latest.get("plausibility_score", 0.5),
                    is_true_positive=latest.get("is_true_positive", True),
                    explanation=latest.get("explanation", ""),
                )

            # Filter by threshold
            if analysis.plausibility_score < min_score:
                continue

            candidates_count += 1

            finding = Finding(
                check_id=row.get("check_id", "unknown"),
                path=row.get("file_path", ""),
                start_line=row.get("start_line", 0),
                end_line=row.get("end_line", 0),
                message=row.get("message", ""),
                severity=row.get("severity", "INFO"),
                snippet=row.get("snippet", ""),
            )

            file_path = finding.path
            if not os.path.isabs(file_path):
                file_path = os.path.normpath(os.path.join(base, file_path.lstrip("/\\")))

            # 2. Extract context & generate PoC
            context = extract_context(file_path, finding.start_line)
            poc_spec = generate_poc(finding, context, analysis, provider_name=provider_name)

            # 3. Execute in sandbox
            result: VerificationResult = execute_poc_in_sandbox(poc_spec, use_docker=use_docker)

            # 4. Persist to DB
            insert_verification_result(
                conn,
                finding_id=finding_id,
                poc_script=poc_spec.script_code,
                status=result.status,
                output_log=result.output_log,
                execution_time_ms=result.execution_time_ms,
            )

            if result.status == "EXPLOIT_CONFIRMED":
                confirmed += 1
            elif result.status == "EXPLOIT_FAILED":
                failed += 1
            else:
                errors += 1

            print(
                f"  [{result.status}] {finding.check_id} @ "
                f"{finding.path}:{finding.start_line} ({result.execution_time_ms:.1f}ms)"
            )
        except Exception as exc:
            errors += 1
            err_msg = f"[EXECUTION ERROR] {exc}"
            print(f"  [EXECUTION_ERROR] Finding #{finding_id}: {exc}")
            insert_verification_result(
                conn,
                finding_id=finding_id,
                poc_script=f"# Verification error: {exc}",
                status="EXECUTION_ERROR",
                output_log=err_msg,
                execution_time_ms=0.0,
            )

    conn.close()

    return VerificationSummary(
        scan_id=scan_id,
        total_findings=len(findings_rows),
        candidates_verified=candidates_count,
        confirmed_count=confirmed,
        failed_count=failed,
        error_count=errors,
        provider=provider_name,
    )
