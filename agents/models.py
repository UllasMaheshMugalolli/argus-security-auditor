"""Data models for the Argus reasoning agent."""

from __future__ import annotations

import datetime
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class CodeContext:
    """Source-code context extracted around a finding via tree-sitter."""

    file_path: str
    target_line: int

    # The function / method that contains the finding
    function_name: Optional[str] = None
    function_body: Optional[str] = None
    function_start_line: Optional[int] = None
    function_end_line: Optional[int] = None

    # Enclosing class (if any)
    class_name: Optional[str] = None

    # Other functions in the same file that call the enclosing function
    callers: List[str] = field(default_factory=list)

    # Top-level import statements
    imports: List[str] = field(default_factory=list)

    # Raw fallback lines (used when tree-sitter parsing fails)
    raw_lines: Optional[str] = None

    def to_prompt_str(self) -> str:
        """Format the context as a string suitable for an LLM prompt."""
        parts: list[str] = []

        parts.append(f"File: {self.file_path}")
        parts.append(f"Target line: {self.target_line}")

        if self.imports:
            parts.append("\n--- Imports ---")
            parts.append("\n".join(self.imports))

        if self.class_name:
            parts.append(f"\nEnclosing class: {self.class_name}")

        if self.function_name and self.function_body:
            parts.append(f"\n--- Function: {self.function_name} "
                         f"(lines {self.function_start_line}–{self.function_end_line}) ---")
            parts.append(self.function_body)
        elif self.raw_lines:
            parts.append("\n--- Code around finding ---")
            parts.append(self.raw_lines)

        if self.callers:
            parts.append("\n--- Intra-file callers ---")
            for caller in self.callers:
                parts.append(caller)

        return "\n".join(parts)


@dataclass
class TraceStep:
    """One step in the agent's reasoning trace."""

    step_number: int
    action: str            # e.g. "extract_context", "build_prompt", "llm_call", "parse_response"
    input_summary: str     # short summary of what went in
    output_summary: str    # short summary of what came out
    timestamp: datetime.datetime = field(
        default_factory=lambda: datetime.datetime.now(datetime.timezone.utc)
    )


@dataclass
class AnalysisResult:
    """Result of LLM analysis of a single finding."""

    plausibility_score: float       # 0.0 (definitely false positive) to 1.0 (definitely real)
    is_true_positive: bool
    explanation: str = ""
    suggested_fix: str = ""

    # Provider metadata
    provider: str = ""              # "groq", "gemini", "ollama", "mock"
    model: str = ""                 # e.g. "llama-3.3-70b-versatile"

    # Reasoning trace for debugging / dashboard playback
    trace: List[TraceStep] = field(default_factory=list)

    # DB id (set after persistence)
    analysis_id: Optional[int] = None
