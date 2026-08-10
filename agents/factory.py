"""Provider factory — create the right ModelProvider by name.

Usage:
    from agents.factory import get_provider
    provider = get_provider("groq")  # or "gemini", "ollama", "mock"
"""

from __future__ import annotations

import os
from typing import Optional

from agents.provider import ModelProvider

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass



def get_provider(name: Optional[str] = None) -> ModelProvider:
    """Create and return a ModelProvider instance.

    Parameters
    ----------
    name:
        Provider name: ``"groq"``, ``"gemini"``, ``"ollama"``, or
        ``"mock"``.  Defaults to the ``MODEL_PROVIDER`` env var, or
        ``"mock"`` if unset.

    Returns
    -------
    ModelProvider

    Raises
    ------
    ValueError
        If the provider name is unknown or required config is missing.
    """
    name = (name or os.environ.get("MODEL_PROVIDER", "mock")).lower().strip()

    if name == "mock":
        from agents.mock_provider import MockProvider
        return MockProvider()

    if name == "groq":
        from agents.groq_provider import GroqProvider
        return GroqProvider()

    if name == "gemini":
        from agents.gemini_provider import GeminiProvider
        return GeminiProvider()

    if name == "ollama":
        from agents.ollama_provider import OllamaProvider
        return OllamaProvider()

    raise ValueError(
        f"Unknown provider '{name}'. "
        f"Valid options: groq, gemini, ollama, mock"
    )
