"""Groq LLM provider for Argus.

Uses the Groq Python SDK for ultra-fast inference on open-source models
(Llama 3, Mixtral, etc.).

Required env vars:
    GROQ_API_KEY   — your Groq API key (starts with gsk_)
    GROQ_MODEL     — model to use (default: llama-3.3-70b-versatile)
"""

from __future__ import annotations

import asyncio
import datetime
import os

from agents.models import AnalysisResult, CodeContext, TraceStep
from agents.provider import ModelProvider
from cli.models import Finding


class GroqProvider(ModelProvider):
    """Groq-backed LLM provider (Llama 3 / Mixtral via Groq Cloud)."""

    provider_name = "groq"

    def __init__(self, api_key: str | None = None, model: str | None = None):
        self.api_key = api_key or os.environ.get("GROQ_API_KEY", "")
        self.model_name = model or os.environ.get("GROQ_MODEL", "llama-3.3-70b-versatile")
        self._client = None  # Lazy-initialized, reused across calls
        self._async_client = None

        if not self.api_key:
            raise ValueError(
                "GROQ_API_KEY is required. Get a free key at https://console.groq.com"
            )

    def analyze_finding(
        self, finding: Finding, context: CodeContext
    ) -> AnalysisResult:
        from groq import Groq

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

        # Step 2: call Groq (reuse client)
        if self._client is None:
            from groq import Groq
            self._client = Groq(api_key=self.api_key, timeout=15.0)
        completion = self._client.chat.completions.create(
            messages=[
                {"role": "system", "content": "You are a senior application security auditor. Respond with JSON only."},
                {"role": "user", "content": prompt},
            ],
            model=self.model_name,
            temperature=0.1,
            max_tokens=1024,
        )
        raw_response = completion.choices[0].message.content or ""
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
        from groq import AsyncGroq

        now = datetime.datetime.now(datetime.timezone.utc)
        trace: list[TraceStep] = []

        prompt = self.build_prompt(finding, context)
        trace.append(TraceStep(
            step_number=1, action="build_prompt",
            input_summary=f"finding={finding.check_id}",
            output_summary=f"prompt_length={len(prompt)}",
            timestamp=now,
        ))

        if self._async_client is None:
            from groq import AsyncGroq
            self._async_client = AsyncGroq(api_key=self.api_key, timeout=15.0)
        completion = await self._async_client.chat.completions.create(
            messages=[
                {"role": "system", "content": "You are a senior application security auditor. Respond with JSON only."},
                {"role": "user", "content": prompt},
            ],
            model=self.model_name,
            temperature=0.1,
            max_tokens=1024,
        )
        raw_response = completion.choices[0].message.content or ""
        trace.append(TraceStep(
            step_number=2, action="llm_call",
            input_summary=f"model={self.model_name}",
            output_summary=f"response_length={len(raw_response)}",
            timestamp=datetime.datetime.now(datetime.timezone.utc),
        ))

        parsed = self.parse_response(raw_response)
        trace.append(TraceStep(
            step_number=3, action="parse_response",
            input_summary=raw_response[:100],
            output_summary=f"score={parsed['plausibility_score']} tp={parsed['is_true_positive']}",
            timestamp=datetime.datetime.now(datetime.timezone.utc),
        ))

        return self._make_result(parsed, trace)
