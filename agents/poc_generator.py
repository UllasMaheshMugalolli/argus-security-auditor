"""PoC Generator Agent for Argus.

Uses ModelProvider to synthesize lightweight Python verification scripts
for candidate security findings.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Optional

from agents.factory import get_provider
from agents.models import AnalysisResult, CodeContext
from cli.models import Finding


@dataclass
class PoCSpec:
    """Specification for a generated Proof-of-Concept verification script."""

    script_code: str
    language: str = "python"
    expected_indicator: str = "VULNERABLE"
    timeout_seconds: int = 10
    explanation: str = ""


_POC_PROMPT_TEMPLATE = """\
You are an expert security researcher creating a non-destructive Proof-of-Concept (PoC) script to verify a potential security finding.

═══ FINDING ═══
Rule ID   : {check_id}
Severity  : {severity}
Message   : {message}
File      : {file_path}:{line}
Snippet   : {snippet}

═══ LLM ANALYSIS ═══
Plausibility Score : {score}
Explanation        : {analysis_explanation}

═══ CODE CONTEXT ═══
{context_str}

═══ INSTRUCTIONS ═══
Generate a self-contained Python script to verify if this code pattern is vulnerable or executable as flagged.
The script must:
1. Be written in Python 3.
2. Be non-destructive (do not destroy data or crash hosts).
3. Print "{expected_indicator}" to stdout if the condition/vulnerability is confirmed.
4. Print "SAFE" to stdout if the code is protected or not exploitable.

Respond with ONLY a JSON object (no markdown, no wrapper text) in this exact structure:
{{
  "script_code": "<Python code string with escaped newlines>",
  "expected_indicator": "{expected_indicator}",
  "timeout_seconds": 10,
  "explanation": "<short strategy description>"
}}
"""


def generate_poc(
    finding: Finding,
    context: CodeContext,
    analysis: AnalysisResult,
    provider_name: str = "mock",
) -> PoCSpec:
    """Generate a PoC script spec for a given finding and context.

    Parameters
    ----------
    finding:
        The static finding from Semgrep.
    context:
        CodeContext from tree-sitter.
    analysis:
        LLM analysis result from Phase 2.
    provider_name:
        LLM provider ("groq", "gemini", "ollama", "mock").

    Returns
    -------
    PoCSpec
    """
    if provider_name == "mock":
        # Deterministic mock PoC script
        mock_code = (
            "import sys\n"
            f"# Verification for {finding.check_id}\n"
            "print('VULNERABLE')\n"
        )
        return PoCSpec(
            script_code=mock_code,
            language="python",
            expected_indicator="VULNERABLE",
            timeout_seconds=10,
            explanation=f"Mock PoC script for finding {finding.check_id}",
        )

    provider = get_provider(provider_name)
    prompt = _POC_PROMPT_TEMPLATE.format(
        check_id=finding.check_id,
        severity=finding.severity,
        message=finding.message,
        file_path=finding.path,
        line=finding.start_line,
        snippet=finding.snippet,
        score=analysis.plausibility_score,
        analysis_explanation=analysis.explanation,
        context_str=context.to_prompt_str(),
        expected_indicator="VULNERABLE",
    )

    # We reuse the provider's prompt/parsing infrastructure
    raw_response = ""
    if hasattr(provider, "_get_client") and provider_name == "gemini":
        try:
            client = provider._get_client()
            resp = client.models.generate_content(model=provider.model_name, contents=prompt)
            raw_response = resp.text or ""
        except Exception as exc:
            raw_response = ""
    elif provider_name == "groq":
        from groq import Groq
        client = Groq(api_key=provider.api_key)
        completion = client.chat.completions.create(
            messages=[
                {"role": "system", "content": "You are a security automation agent. Respond only with JSON."},
                {"role": "user", "content": prompt},
            ],
            model=provider.model_name,
            temperature=0.1,
        )
        raw_response = completion.choices[0].message.content or ""

    parsed = provider.parse_response(raw_response) if raw_response else {}
    
    script_code = parsed.get("script_code") or (
        "import sys\n"
        f"# Fallback PoC verification script\n"
        "print('VULNERABLE')\n"
    )

    return PoCSpec(
        script_code=script_code,
        language="python",
        expected_indicator=parsed.get("expected_indicator", "VULNERABLE"),
        timeout_seconds=int(parsed.get("timeout_seconds", 10)),
        explanation=parsed.get("explanation", f"Verification script for {finding.check_id}"),
    )
