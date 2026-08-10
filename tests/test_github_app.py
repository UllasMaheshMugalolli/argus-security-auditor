"""Tests for GitHub App authentication (agents/github_app.py)."""

from __future__ import annotations

import os
import tempfile
from unittest.mock import MagicMock, patch

import pytest

from agents.github_app import (
    GitHubAppAuth,
    get_auth_token,
    get_github_auth,
    reset_github_auth,
)


class TestGitHubAppAuth:
    """Tests for GitHubAppAuth initialization and state."""

    def setup_method(self):
        reset_github_auth()

    def teardown_method(self):
        reset_github_auth()

    def test_not_configured_by_default(self):
        """Unconfigured instance has is_configured = False."""
        auth = GitHubAppAuth(app_id="", private_key_path="", installation_id="")
        assert not auth.is_configured

    def test_configured_when_all_params_present(self):
        """is_configured is True when APP_ID, PRIVATE_KEY_PATH, and INSTALLATION_ID are present."""
        auth = GitHubAppAuth(
            app_id="123456",
            private_key_path="/path/to/key.pem",
            installation_id="987654",
        )
        assert auth.is_configured

    def test_missing_private_key_file_raises(self):
        """_load_private_key raises FileNotFoundError for missing key file."""
        auth = GitHubAppAuth(
            app_id="123456",
            private_key_path="/nonexistent/key.pem",
            installation_id="987654",
        )
        with pytest.raises(FileNotFoundError):
            auth._load_private_key()

    def test_get_installation_token_unconfigured_raises(self):
        """get_installation_token raises ValueError when not configured."""
        auth = GitHubAppAuth(app_id="", private_key_path="", installation_id="")
        with pytest.raises(ValueError, match="not configured"):
            auth.get_installation_token()

    def test_get_clone_url_format(self):
        """get_clone_url produces x-access-token format."""
        auth = GitHubAppAuth(
            app_id="123456",
            private_key_path="/path/to/key.pem",
            installation_id="987654",
        )
        with patch.object(auth, "get_installation_token", return_value="ghs_test123token"):
            url = auth.get_clone_url("owner", "repo")
            assert url == "https://x-access-token:ghs_test123token@github.com/owner/repo.git"

    def test_verify_repo_access_cached(self):
        """verify_repo_access uses short-TTL cache for repeated calls."""
        auth = GitHubAppAuth(
            app_id="123456",
            private_key_path="/path/to/key.pem",
            installation_id="987654",
        )

        with patch.object(auth, "get_installation_token", return_value="ghs_test123"):
            with patch("urllib.request.urlopen") as mock_urlopen:
                mock_resp = MagicMock()
                mock_resp.status = 200
                mock_resp.__enter__.return_value = mock_resp
                mock_urlopen.return_value = mock_resp

                # First call hits API
                assert auth.verify_repo_access("owner", "repo") is True
                assert mock_urlopen.call_count == 1

                # Second call within TTL hits cache (no new API call)
                assert auth.verify_repo_access("owner", "repo") is True
                assert mock_urlopen.call_count == 1


class TestGetAuthToken:
    """Tests for get_auth_token() helper function."""

    def setup_method(self):
        reset_github_auth()

    def teardown_method(self):
        reset_github_auth()

    @patch.dict(os.environ, {"GITHUB_APP_ID": "", "GITHUB_TOKEN": "ghp_pat123"}, clear=False)
    def test_fallback_to_pat_when_app_unconfigured(self):
        """Falls back to GITHUB_TOKEN PAT when GitHub App is not configured."""
        token = get_auth_token()
        assert token == "ghp_pat123"

    @patch.dict(os.environ, {"GITHUB_APP_ID": "", "GITHUB_TOKEN": ""}, clear=False)
    def test_raises_when_no_auth_configured(self):
        """Raises ValueError when neither App nor PAT is configured."""
        with pytest.raises(ValueError, match="No GitHub authentication configured"):
            get_auth_token()

    @patch.dict(os.environ, {
        "GITHUB_APP_ID": "123456",
        "GITHUB_APP_PRIVATE_KEY_PATH": "/path/key.pem",
        "GITHUB_APP_INSTALLATION_ID": "987654",
        "GITHUB_TOKEN": "ghp_should_be_ignored",
    }, clear=False)
    def test_prefers_github_app_over_pat(self):
        """Prefers GitHub App installation token over PAT when App is configured."""
        auth = get_github_auth()
        with patch.object(auth, "get_installation_token", return_value="ghs_app_token_123"):
            token = get_auth_token()
            assert token == "ghs_app_token_123"
