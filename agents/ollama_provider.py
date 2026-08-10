"""Ollama LLM provider for Argus.

Runs against a local Ollama instance — no API key required, fully
offline.

Optional env vars:
    OLLAMA_HOST   — Ollama server URL (default: http://localhost:11434)
    OLLAMA_MODEL  — model to use (default: llama3.2)
"""

from __future__ import annotations

import datetime
import os

from agents.models import AnalysisResult, CodeContext, TraceStep
from agents.provider import ModelProvider
from cli.models import Finding


class OllamaProvider(ModelProvider):
    """Ollama-backed LLM provider (local inference, no API key)."""

    provider_name = "ollama"

    def __init__(self, host: str | None = None, model: str | None = None):
        self.host = host or os.environ.get("OLLAMA_HOST", "http://localhost:11434")
        self.model_name = model or os.environ.get("OLLAMA_MODEL", "llama3.2")

    def analyze_finding(
        self, finding: Finding, context: CodeContext
    ) -> AnalysisResult:
        import ollama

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

        # Step 2: call Ollama
        client = ollama.Client(host=self.host)
        response = client.chat(
            model=self.model_name,
            messages=[
                {"role": "system", "content": "You are a senior application security auditor. Respond with JSON only."},
                {"role": "user", "content": prompt},
            ],
        )
        raw_response = response.message.content or ""
        trace.append(TraceStep(
            step_number=2, action="llm_call",
            input_summary=f"model={self.model_name} host={self.host}",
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
        import ollama

        now = datetime.datetime.now(datetime.timezone.utc)
        trace: list[TraceStep] = []

        prompt = self.build_prompt(finding, context)
        trace.append(TraceStep(
            step_number=1, action="build_prompt",
            input_summary=f"finding={finding.check_id}",
            output_summary=f"prompt_length={len(prompt)}",
            timestamp=now,
        ))

        client = ollama.AsyncClient(host=self.host)
        response = await client.chat(
            model=self.model_name,
            messages=[
                {"role": "system", "content": "You are a senior application security auditor. Respond with JSON only."},
                {"role": "user", "content": prompt},
            ],
        )
        raw_response = response.message.content or ""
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
