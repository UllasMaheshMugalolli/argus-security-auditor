"""Tests for the token redaction filter (agents/token_redactor.py)."""

from __future__ import annotations

import logging
from unittest.mock import patch

import pytest

from agents.token_redactor import (
    TokenRedactionFilter,
    redact_string,
    scrub_url,
)


class TestRedactString:
    """Tests for the redact_string() function."""

    def test_redacts_github_pat(self):
        """Classic GitHub PAT (ghp_...) is redacted."""
        text = "Token is ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"
        result = redact_string(text)
        assert "ghp_" not in result
        assert "***REDACTED***" in result

    def test_redacts_github_fine_grained(self):
        """Fine-grained PAT (github_pat_...) is redacted."""
        text = "Auth: github_pat_11ABCDEF012345678901_abcdefghijklmnopqrstuvwxyz"
        result = redact_string(text)
        assert "github_pat_" not in result
        assert "***REDACTED***" in result

    def test_redacts_installation_token(self):
        """GitHub App installation token (ghs_...) is redacted."""
        text = "Using ghs_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789"
        result = redact_string(text)
        assert "ghs_" not in result
        assert "***REDACTED***" in result

    def test_redacts_groq_key(self):
        """Groq API key (gsk_...) is redacted."""
        text = "GROQ_API_KEY=gsk_dVTvsgP8uG3bwNkFghXyWGdy"
        result = redact_string(text)
        assert "gsk_" not in result
        assert "***REDACTED***" in result

    def test_redacts_token_in_url(self):
        """Token in x-access-token URL is redacted."""
        text = "Cloning https://x-access-token:ghs_abc123@github.com/owner/repo"
        result = redact_string(text)
        assert "ghs_abc123" not in result
        assert "***REDACTED***" in result

    def test_redacts_bearer_token(self):
        """Bearer tokens in headers are redacted."""
        text = "Authorization: Bearer eyJhbGciOiJSUzI1NiJ9.something"
        result = redact_string(text)
        assert "eyJhbGciOiJSUzI1NiJ9" not in result
        assert "***REDACTED***" in result

    def test_preserves_normal_text(self):
        """Non-sensitive text is not modified."""
        text = "This is a normal log message about scan_id=42"
        result = redact_string(text)
        assert result == text

    def test_multiple_tokens_in_one_string(self):
        """Multiple sensitive patterns in one string are all redacted."""
        text = "key1=ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA key2=gsk_BBBBBBBBBBBBBBBBBBBBBB"
        result = redact_string(text)
        assert "ghp_" not in result
        assert "gsk_" not in result
        assert result.count("***REDACTED***") >= 2


class TestScrubUrl:
    """Tests for scrub_url()."""

    def test_scrubs_token_from_https_url(self):
        """Token in HTTPS GitHub URL is scrubbed."""
        url = "https://ghp_secret123@github.com/owner/repo.git"
        result = scrub_url(url)
        assert "ghp_secret123" not in result
        assert "***@github.com" in result

    def test_preserves_clean_url(self):
        """URL without embedded token is not modified."""
        url = "https://github.com/owner/repo.git"
        result = scrub_url(url)
        # Should not be significantly modified
        assert "github.com/owner/repo" in result

    def test_scrubs_access_token_url(self):
        """x-access-token style URL is scrubbed."""
        url = "https://x-access-token:ghs_abc123@github.com/owner/repo.git"
        result = scrub_url(url)
        assert "ghs_abc123" not in result


class TestTokenRedactionFilter:
    """Tests for the logging filter."""

    def test_filter_redacts_log_message(self):
        """Tokens in log messages are redacted."""
        filt = TokenRedactionFilter()
        record = logging.LogRecord(
            name="test", level=logging.INFO, pathname="",
            lineno=0, msg="Token: ghp_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            args=(), exc_info=None,
        )
        filt.filter(record)
        assert "ghp_" not in record.msg
        assert "***REDACTED***" in record.msg

    def test_filter_redacts_string_args(self):
        """Tokens in log args are redacted."""
        filt = TokenRedactionFilter()
        record = logging.LogRecord(
            name="test", level=logging.INFO, pathname="",
            lineno=0, msg="Clone URL: %s",
            args=("https://ghp_secret@github.com/o/r",),
            exc_info=None,
        )
        filt.filter(record)
        assert "ghp_secret" not in str(record.args)

    def test_filter_always_passes(self):
        """Filter returns True (always passes records through)."""
        filt = TokenRedactionFilter()
        record = logging.LogRecord(
            name="test", level=logging.INFO, pathname="",
            lineno=0, msg="normal message",
            args=(), exc_info=None,
        )
        result = filt.filter(record)
        assert result is True
