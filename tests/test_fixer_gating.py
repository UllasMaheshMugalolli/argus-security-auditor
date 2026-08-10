"""Tests for PR generation gating and test-suite verification (agents/fixer.py & agents/git_ops.py)."""

from __future__ import annotations

import os
from unittest.mock import MagicMock, patch

import pytest

from agents.git_ops import build_pr_body, check_existing_fix_pr


class TestPrBodyBuilder:
    """Tests for build_pr_body() evidence formatting."""

    def test_build_pr_body_includes_disclaimer(self):
        """PR body includes AI-generated fix disclaimer."""
        body = build_pr_body(
            finding_check_id="python-sqli",
            file_path="app/db.py",
            line=42,
            severity="ERROR",
            message="SQL Injection in query",
            analysis_explanation="User input passed directly to cursor.execute",
            verification_status="EXPLOIT_CONFIRMED",
            unified_diff="--- a/app/db.py\n+++ b/app/db.py\n- execute(query)\n+ execute(query, params)",
            fix_explanation="Parameterized the query.",
        )
        assert "AI-generated fix" in body
        assert "python-sqli" in body
        assert "app/db.py:42" in body
        assert "EXPLOIT_CONFIRMED" in body

    def test_build_pr_body_includes_exploit_log_url(self):
        """PR body links signed artifact URL when provided."""
        signed_url = "https://s3.amazonaws.com/bucket/scans/1/exploit.log?X-Amz-Signature=abc"
        body = build_pr_body(
            finding_check_id="python-sqli",
            file_path="app/db.py",
            line=42,
            severity="ERROR",
            message="SQL Injection",
            analysis_explanation="Explanation",
            verification_status="EXPLOIT_CONFIRMED",
            unified_diff="diff",
            fix_explanation="Fix",
            exploit_log_url=signed_url,
        )
        assert "View sandbox execution log" in body
        assert signed_url in body


class TestCheckExistingFixPr:
    """Tests for idempotent PR check."""

    @patch("github.Github")
    def test_returns_existing_pr_info(self, mock_github_cls):
        """Returns dict with number, state, and html_url if matching PR exists."""
        mock_gh = MagicMock()
        mock_github_cls.return_value = mock_gh

        mock_repo = MagicMock()
        mock_gh.get_repo.return_value = mock_repo

        mock_pr = MagicMock()
        mock_pr.number = 15
        mock_pr.state = "open"
        mock_pr.html_url = "https://github.com/owner/repo/pull/15"
        mock_pr.merged = False
        mock_repo.get_pulls.return_value = [mock_pr]

        result = check_existing_fix_pr("token", "owner", "repo", "argus/fix-sqli")

        assert result is not None
        assert result["number"] == 15
        assert result["state"] == "open"
        assert result["html_url"] == "https://github.com/owner/repo/pull/15"

    @patch("github.Github")
    def test_returns_none_when_no_pr_exists(self, mock_github_cls):
        """Returns None if no matching PR exists."""
        mock_gh = MagicMock()
        mock_github_cls.return_value = mock_gh
        mock_repo = MagicMock()
        mock_gh.get_repo.return_value = mock_repo
        mock_repo.get_pulls.return_value = []

        result = check_existing_fix_pr("token", "owner", "repo", "argus/fix-nonexistent")

        assert result is None
