"""Mock LLM provider for testing and development.

Returns deterministic results without making any API calls.
"""

from __future__ import annotations

import datetime

from agents.models import AnalysisResult, CodeContext, TraceStep
from agents.provider import ModelProvider
from cli.models import Finding


# Severity → plausibility mapping for realistic-ish mock scores
_SEVERITY_SCORES = {
    "ERROR": 0.85,
    "WARNING": 0.60,
    "INFO": 0.30,
}


class MockProvider(ModelProvider):
    """Deterministic provider for testing — no API calls."""

    provider_name = "mock"
    model_name = "mock-v1"

    def __init__(
        self,
        default_score: float | None = None,
        default_explanation: str | None = None,
        default_is_tp: bool | None = None,
    ):
        self._default_score = default_score
        self._default_explanation = default_explanation
        self._default_is_tp = default_is_tp

    def analyze_finding(
        self, finding: Finding, context: CodeContext
    ) -> AnalysisResult:
        now = datetime.datetime.now(datetime.timezone.utc)

        # Build trace
        trace = [
            TraceStep(
                step_number=1,
                action="extract_context",
                input_summary=f"file={context.file_path} line={context.target_line}",
                output_summary=f"function={context.function_name or 'N/A'}",
                timestamp=now,
            ),
            TraceStep(
                step_number=2,
                action="build_prompt",
                input_summary=f"finding={finding.check_id}",
                output_summary="prompt_built (mock — no LLM call)",
                timestamp=now,
            ),
            TraceStep(
                step_number=3,
                action="mock_analysis",
                input_summary="using deterministic scoring",
                output_summary="analysis_complete",
                timestamp=now,
            ),
        ]

        # Compute score
        if self._default_score is not None:
            score = self._default_score
        else:
            score = _SEVERITY_SCORES.get(finding.severity.upper(), 0.5)

        # Determine true-positive status
        if self._default_is_tp is not None:
            is_tp = self._default_is_tp
        else:
            is_tp = score >= 0.5

        # Explanation
        if self._default_explanation is not None:
            explanation = self._default_explanation
        else:
            if is_tp:
                explanation = (
                    f"[MOCK] The finding '{finding.check_id}' in "
                    f"{finding.path}:{finding.start_line} appears to be a "
                    f"genuine {finding.severity} issue. The flagged pattern "
                    f"matches a known vulnerability class."
                )
            else:
                explanation = (
                    f"[MOCK] The finding '{finding.check_id}' in "
                    f"{finding.path}:{finding.start_line} is likely a false "
                    f"positive. Context suggests adequate sanitization."
                )

        suggested_fix = (
            f"[MOCK] Review the code at {finding.path}:{finding.start_line} "
            f"and consider applying input validation or using a safer API."
        )

        return AnalysisResult(
            plausibility_score=score,
            is_true_positive=is_tp,
            explanation=explanation,
            suggested_fix=suggested_fix,
            provider=self.provider_name,
            model=self.model_name,
            trace=trace,
        )

    async def analyze_finding_async(
        self, finding: Finding, context: CodeContext
    ) -> AnalysisResult:
        """Async version — same as sync for mock."""
        return self.analyze_finding(finding, context)
