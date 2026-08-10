"""Analysis pipeline orchestrator.

Ties together: code context extraction → LLM analysis → DB persistence.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass
from typing import Optional

# Ensure project root is on sys.path
_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from agents.context_extractor import extract_context
from agents.factory import get_provider
from agents.models import AnalysisResult, CodeContext
from cli.db import (
    get_connection,
    init_schema,
    insert_analysis_result,
    insert_trace_step,
    list_analyses_for_scan,
    list_findings,
)
from cli.models import Finding


@dataclass
class AnalysisSummary:
    """Summary statistics for a batch analysis run."""

    scan_id: int
    total_findings: int
    total_analyzed: int
    true_positives: int
    false_positives: int
    avg_score: float
    provider: str


def analyze_scan(
    scan_id: int,
    database_url: str,
    provider_name: str = "mock",
    repo_base_path: Optional[str] = None,
) -> AnalysisSummary:
    """Run LLM analysis on all findings for a scan.

    Parameters
    ----------
    scan_id:
        The scan whose findings to analyze.
    database_url:
        Postgres connection URL.
    provider_name:
        LLM provider to use (``"groq"``, ``"gemini"``, ``"ollama"``,
        ``"mock"``).
    repo_base_path:
        If findings have relative paths, resolve them against this base.
        Defaults to the current working directory.

    Returns
    -------
    AnalysisSummary
    """
    conn = get_connection(database_url)
    init_schema(conn)

    provider = get_provider(provider_name)
    base = repo_base_path or os.getcwd()

    # Fetch findings
    finding_rows = list_findings(conn, scan_id)
    if not finding_rows:
        conn.close()
        return AnalysisSummary(
            scan_id=scan_id, total_findings=0, total_analyzed=0,
            true_positives=0, false_positives=0, avg_score=0.0,
            provider=provider_name,
        )

    total_score = 0.0
    tp_count = 0
    fp_count = 0
    analyzed = 0

    for row in finding_rows:
        finding = Finding(
            check_id=row.get("check_id", "unknown"),
            path=row.get("file_path", ""),
            start_line=row.get("start_line", 0),
            end_line=row.get("end_line", 0),
            message=row.get("message", ""),
            severity=row.get("severity", "INFO"),
            snippet=row.get("snippet", ""),
        )
        finding_id = row["id"]

        # 1. Extract code context
        file_path = finding.path
        if not os.path.isabs(file_path):
            file_path = os.path.join(base, file_path)

        # Detect language from extension
        lang = "python"
        ext = os.path.splitext(file_path)[1].lower()
        if ext in (".js", ".jsx", ".ts", ".tsx"):
            lang = "javascript"
        elif ext in (".java",):
            lang = "java"

        context = extract_context(file_path, finding.start_line, language=lang)

        # 2. Run LLM analysis
        try:
            result: AnalysisResult = provider.analyze_finding(finding, context)
        except Exception as exc:
            print(f"  [!] Analysis failed for finding {finding_id}: {exc}")
            continue

        # 3. Persist to DB
        analysis_id = insert_analysis_result(
            conn,
            finding_id=finding_id,
            provider=result.provider,
            model=result.model,
            plausibility_score=result.plausibility_score,
            is_true_positive=result.is_true_positive,
            explanation=result.explanation,
            suggested_fix=result.suggested_fix,
        )

        # 4. Persist trace steps
        for step in result.trace:
            insert_trace_step(
                conn,
                analysis_id=analysis_id,
                step_number=step.step_number,
                action=step.action,
                input_summary=step.input_summary,
                output_summary=step.output_summary,
            )

        # Stats
        total_score += result.plausibility_score
        if result.is_true_positive:
            tp_count += 1
        else:
            fp_count += 1
        analyzed += 1

        print(
            f"  [{result.plausibility_score:.2f}] "
            f"{'TP' if result.is_true_positive else 'FP'} "
            f"{finding.check_id} @ {finding.path}:{finding.start_line}"
        )

    conn.close()

    return AnalysisSummary(
        scan_id=scan_id,
        total_findings=len(finding_rows),
        total_analyzed=analyzed,
        true_positives=tp_count,
        false_positives=fp_count,
        avg_score=total_score / analyzed if analyzed > 0 else 0.0,
        provider=provider_name,
    )


def analyze_single_finding(
    finding: Finding,
    file_path: str,
    provider_name: str = "mock",
) -> AnalysisResult:
    """Analyze a single finding without DB persistence.

    Useful for one-off analysis from the API or CLI.
    """
    provider = get_provider(provider_name)

    lang = "python"
    ext = os.path.splitext(file_path)[1].lower()
    if ext in (".js", ".jsx", ".ts", ".tsx"):
        lang = "javascript"

    context = extract_context(file_path, finding.start_line, language=lang)
    return provider.analyze_finding(finding, context)
