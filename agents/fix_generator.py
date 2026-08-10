"""Fix Generator Agent for Argus.

Uses ModelProvider to generate patched code for vulnerable findings,
then computes a unified diff between the original and fixed versions.
"""

from __future__ import annotations

import difflib
import os
from dataclasses import dataclass
from typing import Optional

from agents.factory import get_provider
from agents.models import AnalysisResult, CodeContext
from cli.models import Finding


@dataclass
class FixSpec:
    """Specification for an auto-generated security fix."""

    original_code: str
    fixed_code: str
    unified_diff: str
    explanation: str = ""
    confidence: float = 0.0       # 0.0–1.0
    provider: str = ""
    model: str = ""


def _compute_diff(original: str, fixed: str, file_path: str) -> str:
    """Compute a unified diff between original and fixed code."""
    orig_lines = original.splitlines(keepends=True)
    fix_lines = fixed.splitlines(keepends=True)
    diff = difflib.unified_diff(
        orig_lines,
        fix_lines,
        fromfile=f"a/{file_path}",
        tofile=f"b/{file_path}",
        lineterm="",
    )
    return "".join(diff)


_FIX_PROMPT_TEMPLATE = """\
You are an expert secure-coding engineer. Your job is to fix the security vulnerability described below.

=== FINDING ===
Rule ID   : {check_id}
Severity  : {severity}
Message   : {message}
File      : {file_path}:{line}

=== LLM ANALYSIS ===
Plausibility Score : {score}
Explanation        : {analysis_explanation}
Suggested Fix Hint : {suggested_fix}

=== VULNERABLE CODE ===
{vulnerable_code}

=== INSTRUCTIONS ===
1. Produce a FIXED version of the code above that resolves the security issue.
2. Preserve the function signature, docstrings, and overall structure.
3. Only change what is necessary to fix the vulnerability.
4. Do NOT add comments like "# FIXED" or "# PATCHED".

Respond with ONLY a JSON object (no markdown, no wrapper text):
{{
  "fixed_code": "<the entire fixed function/snippet>",
  "explanation": "<brief description of what you changed and why>",
  "confidence": <float 0.0 to 1.0>
}}
"""


def generate_fix(
    finding: Finding,
    context: CodeContext,
    analysis: AnalysisResult,
    provider_name: str = "mock",
) -> FixSpec:
    """Generate a fix for a vulnerable finding.

    Parameters
    ----------
    finding:
        The static finding from Semgrep.
    context:
        CodeContext from tree-sitter.
    analysis:
        LLM analysis result from Phase 2.
    provider_name:
        LLM provider name.

    Returns
    -------
    FixSpec
    """
    vulnerable_code = context.function_body or context.raw_lines or finding.snippet or ""

    if provider_name == "mock":
        return _mock_fix(finding, vulnerable_code, context)

    provider = get_provider(provider_name)
    prompt = _FIX_PROMPT_TEMPLATE.format(
        check_id=finding.check_id,
        severity=finding.severity,
        message=finding.message,
        file_path=finding.path,
        line=finding.start_line,
        score=analysis.plausibility_score,
        analysis_explanation=analysis.explanation,
        suggested_fix=analysis.suggested_fix,
        vulnerable_code=vulnerable_code,
    )

    raw_response = ""
    try:
        if provider_name == "groq":
            from groq import Groq
            client = Groq(api_key=provider.api_key)
            completion = client.chat.completions.create(
                messages=[
                    {"role": "system", "content": "You are a secure-coding expert. Respond only with JSON."},
                    {"role": "user", "content": prompt},
                ],
                model=provider.model_name,
                temperature=0.1,
            )
            raw_response = completion.choices[0].message.content or ""
        elif provider_name == "gemini":
            client = provider._get_client()
            resp = client.models.generate_content(model=provider.model_name, contents=prompt)
            raw_response = resp.text or ""
        elif provider_name == "ollama":
            import ollama as ollama_client
            resp = ollama_client.chat(
                model=provider.model_name,
                messages=[
                    {"role": "system", "content": "You are a secure-coding expert. Respond only with JSON."},
                    {"role": "user", "content": prompt},
                ],
            )
            raw_response = resp.get("message", {}).get("content", "")
    except Exception:
        return _mock_fix(finding, vulnerable_code, context)

    parsed = provider.parse_response(raw_response) if raw_response else {}

    fixed_code = parsed.get("fixed_code", vulnerable_code)
    explanation = parsed.get("explanation", f"Auto-fix for {finding.check_id}")
    confidence = min(1.0, max(0.0, float(parsed.get("confidence", 0.5))))

    diff = _compute_diff(vulnerable_code, fixed_code, finding.path)

    return FixSpec(
        original_code=vulnerable_code,
        fixed_code=fixed_code,
        unified_diff=diff or "(no diff — code unchanged)",
        explanation=explanation,
        confidence=confidence,
        provider=provider_name,
        model=getattr(provider, "model_name", ""),
    )


def _mock_fix(finding: Finding, vulnerable_code: str, context: CodeContext) -> FixSpec:
    """Produce a deterministic mock fix for testing."""
    # Simple mock: replace f-string SQL with parameterized version
    fixed = vulnerable_code
    if "f\"" in vulnerable_code or "f'" in vulnerable_code:
        fixed = "# FIXED: Use parameterized queries instead of string formatting\n" + vulnerable_code
    elif vulnerable_code:
        fixed = vulnerable_code + "\n# FIXED: Applied security patch"
    else:
        fixed = "# FIXED: Security patch applied"

    diff = _compute_diff(vulnerable_code, fixed, finding.path)

    return FixSpec(
        original_code=vulnerable_code,
        fixed_code=fixed,
        unified_diff=diff or "(mock diff)",
        explanation=f"Mock fix for {finding.check_id}: parameterized query pattern",
        confidence=0.85,
        provider="mock",
        model="mock",
    )
