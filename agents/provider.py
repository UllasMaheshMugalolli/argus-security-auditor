"""ModelProvider — abstract base class for LLM providers.

Every provider (Groq, Gemini, Ollama, Mock) inherits from this and
implements ``analyze_finding`` / ``analyze_finding_async``.  The shared
prompt-building and response-parsing logic lives here.
"""

from __future__ import annotations

import json
import re
from abc import ABC, abstractmethod
from typing import Optional

from agents.models import AnalysisResult, CodeContext, TraceStep
from cli.models import Finding


class ModelProvider(ABC):
    """Abstract base for all LLM providers in Argus."""

    provider_name: str = "base"
    model_name: str = ""

    # ---- abstract methods (provider-specific) ----

    @abstractmethod
    def analyze_finding(
        self, finding: Finding, context: CodeContext
    ) -> AnalysisResult:
        """Synchronously analyze a finding and return an AnalysisResult."""
        ...

    @abstractmethod
    async def analyze_finding_async(
        self, finding: Finding, context: CodeContext
    ) -> AnalysisResult:
        """Asynchronously analyze a finding and return an AnalysisResult."""
        ...

    # ---- shared prompt builder ----

    def build_prompt(self, finding: Finding, context: CodeContext) -> str:
        """Build a structured analysis prompt for the LLM.

        The prompt instructs the model to act as a security auditor and
        return a JSON verdict.
        """
        prompt = f"""\
You are a senior application security auditor. A static analysis tool (Semgrep)
has reported the following potential vulnerability. Your job is to analyze the
code context and determine whether this is a TRUE POSITIVE (real vulnerability)
or a FALSE POSITIVE (not exploitable / not a real issue).

═══ FINDING ═══
Rule ID    : {finding.check_id}
Severity   : {finding.severity}
Message    : {finding.message}
File       : {finding.path}
Lines      : {finding.start_line}–{finding.end_line}
Snippet    : {finding.snippet}

═══ CODE CONTEXT ═══
{context.to_prompt_str()}

═══ INSTRUCTIONS ═══
Analyze the finding carefully. Consider:
1. Is the flagged code pattern actually dangerous in this specific context?
2. Are there any sanitization, validation, or access controls that mitigate it?
3. Could an attacker realistically exploit this?
4. What would you recommend to fix it (if it is real)?

Respond with ONLY a JSON object (no markdown, no code fences) in this exact format:
{{
  "plausibility_score": <float between 0.0 and 1.0>,
  "is_true_positive": <true or false>,
  "explanation": "<2-4 sentences explaining your reasoning>",
  "suggested_fix": "<brief code fix or mitigation recommendation>"
}}
"""
        return prompt

    # ---- shared response parser ----

    def parse_response(self, raw_text: str) -> dict:
        """Extract the JSON verdict from the LLM's raw response text.

        Tolerates markdown code fences, extra whitespace, and other
        wrapper text around the JSON object.
        """
        text = raw_text.strip()

        # Strip markdown code fences if present
        text = re.sub(r"^```(?:json)?\s*", "", text)
        text = re.sub(r"\s*```$", "", text)
        text = text.strip()

        # Try direct parse
        try:
            data = json.loads(text)
            if isinstance(data, dict):
                return self._validate_response(data)
        except json.JSONDecodeError:
            pass

        # Fallback: find first { ... } block
        match = re.search(r"\{[^{}]*\}", text, re.DOTALL)
        if match:
            try:
                data = json.loads(match.group())
                if isinstance(data, dict):
                    return self._validate_response(data)
            except json.JSONDecodeError:
                pass

        # If all parsing fails, return a conservative default
        return {
            "plausibility_score": 0.5,
            "is_true_positive": True,
            "explanation": f"Could not parse LLM response. Raw: {raw_text[:200]}",
            "suggested_fix": "",
        }

    def _validate_response(self, data: dict) -> dict:
        """Ensure the response dict has all required keys with valid types."""
        score = data.get("plausibility_score", 0.5)
        try:
            score = float(score)
            score = max(0.0, min(1.0, score))
        except (TypeError, ValueError):
            score = 0.5

        return {
            "plausibility_score": score,
            "is_true_positive": bool(data.get("is_true_positive", True)),
            "explanation": str(data.get("explanation", "")),
            "suggested_fix": str(data.get("suggested_fix", "")),
        }

    def _make_result(
        self,
        parsed: dict,
        trace: list[TraceStep] | None = None,
    ) -> AnalysisResult:
        """Build an AnalysisResult from a parsed response dict."""
        return AnalysisResult(
            plausibility_score=parsed["plausibility_score"],
            is_true_positive=parsed["is_true_positive"],
            explanation=parsed["explanation"],
            suggested_fix=parsed["suggested_fix"],
            provider=self.provider_name,
            model=self.model_name,
            trace=trace or [],
        )
