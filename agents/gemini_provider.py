"""Google Gemini LLM provider for Argus.

Uses the google-genai SDK (the modern replacement for
google-generativeai).

Required env vars:
    GEMINI_API_KEY  — your Gemini API key (starts with AIza)
    GEMINI_MODEL    — model to use (default: gemini-2.0-flash)
"""

from __future__ import annotations

import asyncio
import datetime
import os

from agents.models import AnalysisResult, CodeContext, TraceStep
from agents.provider import ModelProvider
from cli.models import Finding


class GeminiProvider(ModelProvider):
    """Google Gemini-backed LLM provider."""

    provider_name = "gemini"

    def __init__(self, api_key: str | None = None, model: str | None = None):
        self.api_key = api_key or os.environ.get("GEMINI_API_KEY", "")
        self.model_name = model or os.environ.get("GEMINI_MODEL", "gemini-3.6-flash")

        if not self.api_key:
            raise ValueError(
                "GEMINI_API_KEY is required. Get a free key at "
                "https://aistudio.google.com/apikey"
            )

    def _get_client(self):
        from google import genai
        return genai.Client(api_key=self.api_key)

    def analyze_finding(
        self, finding: Finding, context: CodeContext
    ) -> AnalysisResult:
        now = datetime.datetime.now(datetime.timezone.utc)
        trace: list[TraceStep] = []

        # Step 1: build prompt
        prompt = self.build_prompt(finding, context)
        trace.append(TraceStep(
            step_number=1, action="build_prompt",
            input_summary=f"finding={finding.check_id} file={context.file_path}",
            output_summary=f"prompt_length={len(prompt)}",
            timestamp=now,
        ))

        # Step 2: call Gemini
        client = self._get_client()
        response = client.models.generate_content(
            model=self.model_name,
            contents=prompt,
        )
        raw_response = response.text or ""
        trace.append(TraceStep(
            step_number=2, action="llm_call",
            input_summary=f"model={self.model_name}",
            output_summary=f"response_length={len(raw_response)}",
            timestamp=datetime.datetime.now(datetime.timezone.utc),
        ))

        # Step 3: parse response
        parsed = self.parse_response(raw_response)
        trace.append(TraceStep(
            step_number=3, action="parse_response",
            input_summary=raw_response[:100],
            output_summary=f"score={parsed['plausibility_score']} tp={parsed['is_true_positive']}",
            timestamp=datetime.datetime.now(datetime.timezone.utc),
        ))

        return self._make_result(parsed, trace)

    async def analyze_finding_async(
        self, finding: Finding, context: CodeContext
    ) -> AnalysisResult:
        """Async wrapper — runs the sync Gemini call in a thread."""
        return await asyncio.to_thread(self.analyze_finding, finding, context)
