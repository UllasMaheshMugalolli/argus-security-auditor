"""Token redaction filter for Argus logging.

Prevents sensitive credentials (GitHub tokens, API keys, etc.) from
leaking into log files, error messages, or stack traces.

Applied globally to all Argus loggers on startup::

    from agents.token_redactor import install_redaction_filter
    install_redaction_filter()
"""

from __future__ import annotations

import logging
import re
from typing import List, Pattern


# ---------------------------------------------------------------------------
# Patterns to redact
# ---------------------------------------------------------------------------

_SENSITIVE_PATTERNS: List[Pattern] = [
    # GitHub Personal Access Token (classic)
    re.compile(r"ghp_[A-Za-z0-9_]{36,}"),
    # GitHub App installation token
    re.compile(r"ghs_[A-Za-z0-9_]{36,}"),
    # Fine-grained PAT
    re.compile(r"github_pat_[A-Za-z0-9_]{22,}"),
    # GitHub OAuth token
    re.compile(r"gho_[A-Za-z0-9_]{36,}"),
    # Token in git clone/push URL  (x-access-token:TOKEN@github.com)
    re.compile(r"x-access-token:[^\s@]+"),
    # Token embedded in https://TOKEN@github.com URLs
    re.compile(r"https://[A-Za-z0-9_]+@github\.com"),
    # Groq API key
    re.compile(r"gsk_[A-Za-z0-9_]{20,}"),
    # Generic bearer token in headers
    re.compile(r"[Bb]earer\s+[A-Za-z0-9\-_.~+/]+=*"),
    # AWS-style secret keys (40 chars)
    re.compile(r"(?<![A-Za-z0-9])[A-Za-z0-9/+]{40}(?![A-Za-z0-9])"),
]

_REDACTED = "***REDACTED***"


def redact_string(text: str) -> str:
    """Replace all sensitive patterns in *text* with ``***REDACTED***``."""
    for pattern in _SENSITIVE_PATTERNS:
        text = pattern.sub(_REDACTED, text)
    return text


# ---------------------------------------------------------------------------
# Logging filter
# ---------------------------------------------------------------------------

class TokenRedactionFilter(logging.Filter):
    """Logging filter that redacts sensitive tokens from log records.

    Applies pattern-based redaction to the formatted log message,
    exception text, and all string arguments.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        # Redact the message
        if isinstance(record.msg, str):
            record.msg = redact_string(record.msg)

        # Redact string arguments
        if record.args:
            if isinstance(record.args, dict):
                record.args = {
                    k: redact_string(str(v)) if isinstance(v, str) else v
                    for k, v in record.args.items()
                }
            elif isinstance(record.args, tuple):
                record.args = tuple(
                    redact_string(str(a)) if isinstance(a, str) else a
                    for a in record.args
                )

        # Redact exception info if present
        if record.exc_text:
            record.exc_text = redact_string(record.exc_text)

        return True  # Always pass the record through


# ---------------------------------------------------------------------------
# Installation
# ---------------------------------------------------------------------------

_filter_installed = False


def install_redaction_filter() -> None:
    """Install the token redaction filter on the root logger.

    Safe to call multiple times — installs only once.
    """
    global _filter_installed
    if _filter_installed:
        return

    root_logger = logging.getLogger()
    redaction_filter = TokenRedactionFilter()

    # Add to root logger
    root_logger.addFilter(redaction_filter)

    # Also add to all existing handlers
    for handler in root_logger.handlers:
        handler.addFilter(redaction_filter)

    _filter_installed = True
    logging.getLogger("argus.security").info(
        "Token redaction filter installed on root logger."
    )


def scrub_url(url: str) -> str:
    """Scrub credentials from a URL for safe logging.

    Example::

        >>> scrub_url("https://ghp_abc123@github.com/owner/repo.git")
        'https://***@github.com/owner/repo.git'
    """
    # Pattern: https://TOKEN@github.com/...
    scrubbed = re.sub(
        r"(https?://)([^@]+)(@github\.com)",
        r"\1***\3",
        url,
    )
    return scrubbed
