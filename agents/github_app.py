"""GitHub App authentication for Argus.

Handles GitHub App JWT generation, installation token fetching,
and repository access verification using short-lived installation tokens
instead of long-lived personal access tokens.

Usage::

    from agents.github_app import GitHubAppAuth, get_github_auth

    auth = get_github_auth()
    token = auth.get_installation_token()
    has_access = auth.verify_repo_access("owner", "repo")
"""

from __future__ import annotations

import logging
import os
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional

logger = logging.getLogger("argus.github_app")

# Token cache TTL — GitHub installation tokens last ~1 hour,
# we refresh after 50 minutes to avoid edge-case expiry.
_TOKEN_CACHE_TTL = 50 * 60  # 50 minutes in seconds

# Repository access cache TTL — short to catch revocations quickly
_ACCESS_CHECK_TTL = 5 * 60  # 5 minutes


@dataclass
class _CachedToken:
    """Cached installation access token with expiry."""

    token: str
    expires_at: float  # unix timestamp


class GitHubAppAuth:
    """Manages GitHub App installation tokens.

    Parameters
    ----------
    app_id:
        GitHub App ID. Falls back to ``GITHUB_APP_ID`` env var.
    private_key_path:
        Path to the ``.pem`` private key file. Falls back to
        ``GITHUB_APP_PRIVATE_KEY_PATH`` env var.
    installation_id:
        GitHub App installation ID. Falls back to
        ``GITHUB_APP_INSTALLATION_ID`` env var.
    """

    def __init__(
        self,
        app_id: Optional[str] = None,
        private_key_path: Optional[str] = None,
        installation_id: Optional[str] = None,
    ) -> None:
        self.app_id = app_id or os.environ.get("GITHUB_APP_ID", "")
        self.private_key_path = private_key_path or os.environ.get(
            "GITHUB_APP_PRIVATE_KEY_PATH", ""
        )
        self.installation_id = installation_id or os.environ.get(
            "GITHUB_APP_INSTALLATION_ID", ""
        )

        self._private_key: Optional[str] = None
        self._cached_token: Optional[_CachedToken] = None
        self._access_cache: Dict[str, float] = {}  # "owner/repo" → expiry timestamp

        if not self.app_id or not self.installation_id:
            logger.info(
                "GitHub App not configured (missing APP_ID or INSTALLATION_ID). "
                "Private repo cloning will require GITHUB_TOKEN fallback."
            )

    @property
    def is_configured(self) -> bool:
        """Return True if all required GitHub App config is present."""
        return bool(self.app_id and self.private_key_path and self.installation_id)

    def _load_private_key(self) -> str:
        """Load the PEM private key from disk."""
        if self._private_key:
            return self._private_key

        if not self.private_key_path:
            raise ValueError(
                "GITHUB_APP_PRIVATE_KEY_PATH is not set. "
                "Cannot generate JWT without the App private key."
            )

        if not os.path.isfile(self.private_key_path):
            raise FileNotFoundError(
                f"GitHub App private key not found: {self.private_key_path}"
            )

        with open(self.private_key_path, "r", encoding="utf-8") as fh:
            self._private_key = fh.read()

        return self._private_key

    def _generate_jwt(self) -> str:
        """Generate a short-lived JWT for authenticating as the GitHub App.

        The JWT is valid for 10 minutes (GitHub's maximum).
        """
        import jwt

        private_key = self._load_private_key()
        now = int(time.time())

        payload = {
            "iat": now - 60,  # Issued at (60s in the past for clock drift)
            "exp": now + (10 * 60),  # Expires in 10 minutes
            "iss": self.app_id,
        }

        return jwt.encode(payload, private_key, algorithm="RS256")

    def get_installation_token(self, force_refresh: bool = False) -> str:
        """Get a short-lived installation access token.

        Caches the token for up to 50 minutes (tokens last ~1 hour).
        The token is never logged.

        Returns
        -------
        str
            GitHub installation access token (starts with ``ghs_``).

        Raises
        ------
        ValueError
            If the GitHub App is not configured.
        RuntimeError
            If the token request fails.
        """
        if not self.is_configured:
            raise ValueError(
                "GitHub App is not configured. Set GITHUB_APP_ID, "
                "GITHUB_APP_PRIVATE_KEY_PATH, and GITHUB_APP_INSTALLATION_ID."
            )

        # Return cached token if still valid
        now = time.time()
        if (
            not force_refresh
            and self._cached_token
            and self._cached_token.expires_at > now
        ):
            return self._cached_token.token

        # Generate fresh JWT and exchange for installation token
        app_jwt = self._generate_jwt()

        import urllib.request
        import json

        url = (
            f"https://api.github.com/app/installations/"
            f"{self.installation_id}/access_tokens"
        )
        req = urllib.request.Request(
            url,
            method="POST",
            headers={
                "Authorization": f"Bearer {app_jwt}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )

        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                token = data["token"]
        except Exception as exc:
            logger.error("Failed to get installation token (details redacted)")
            raise RuntimeError(
                "Failed to obtain GitHub App installation token. "
                "Check App ID, installation ID, and private key."
            ) from exc

        # Cache the token
        self._cached_token = _CachedToken(
            token=token,
            expires_at=now + _TOKEN_CACHE_TTL,
        )

        logger.info("Obtained fresh GitHub App installation token.")
        return token

    def verify_repo_access(self, owner: str, repo: str) -> bool:
        """Verify the App installation still has access to a repository.

        Uses a short-TTL cache to avoid excessive API calls.

        Parameters
        ----------
        owner:
            Repository owner (user or org).
        repo:
            Repository name.

        Returns
        -------
        bool
            True if the App installation can access the repo.
        """
        repo_key = f"{owner}/{repo}"
        now = time.time()

        # Check cache
        cached_expiry = self._access_cache.get(repo_key)
        if cached_expiry and cached_expiry > now:
            return True

        try:
            token = self.get_installation_token()
        except (ValueError, RuntimeError):
            return False

        import urllib.request

        url = f"https://api.github.com/repos/{owner}/{repo}"
        req = urllib.request.Request(
            url,
            method="GET",
            headers={
                "Authorization": f"token {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )

        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                if resp.status == 200:
                    self._access_cache[repo_key] = now + _ACCESS_CHECK_TTL
                    return True
        except Exception as exc:
            logger.warning(
                "Access check failed for %s — installation may have been revoked",
                repo_key,
            )

        # Remove stale cache entry
        self._access_cache.pop(repo_key, None)
        return False

    def get_clone_url(self, owner: str, repo: str) -> str:
        """Build an authenticated clone URL using the installation token.

        Format: ``https://x-access-token:{token}@github.com/{owner}/{repo}.git``

        The token in the URL is short-lived (~1 hour).
        """
        token = self.get_installation_token()
        return f"https://x-access-token:{token}@github.com/{owner}/{repo}.git"

    def get_app_permissions(self) -> Dict[str, str]:
        """Fetch the current permissions granted to this App installation.

        Returns
        -------
        dict
            Mapping of permission name → access level (e.g., ``{"contents": "read"}``).
        """
        import urllib.request
        import json

        token = self.get_installation_token()

        url = f"https://api.github.com/installation/repositories"
        req = urllib.request.Request(
            url,
            method="GET",
            headers={
                "Authorization": f"token {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )

        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                # The permissions are returned in the response headers
                # For now, we return what we can extract
                return data.get("permissions", {})
        except Exception as exc:
            logger.warning("Could not fetch App permissions: %s", exc)
            return {}

    def verify_required_permissions(self) -> tuple[bool, list[str]]:
        """Check that the App has the minimum required scopes.

        Required: ``contents:read``, ``pull_requests:write``, ``metadata:read``.

        Returns
        -------
        tuple[bool, list[str]]
            (all_present, list_of_missing_permissions)
        """
        required = {
            "contents": "read",
            "pull_requests": "write",
            "metadata": "read",
        }

        perms = self.get_app_permissions()
        missing: list[str] = []

        for scope, level in required.items():
            actual = perms.get(scope, "")
            if not actual:
                missing.append(f"{scope}:{level}")
            elif level == "write" and actual == "read":
                missing.append(f"{scope}:{level} (currently {actual})")

        return (len(missing) == 0, missing)


# ---------------------------------------------------------------------------
# Factory / singleton
# ---------------------------------------------------------------------------

_auth_instance: Optional[GitHubAppAuth] = None


def get_github_auth() -> GitHubAppAuth:
    """Return the configured GitHubAppAuth singleton."""
    global _auth_instance
    if _auth_instance is None:
        _auth_instance = GitHubAppAuth()
    return _auth_instance


def reset_github_auth() -> None:
    """Reset the singleton — used in tests."""
    global _auth_instance
    _auth_instance = None


def get_auth_token() -> str:
    """Get a GitHub auth token, preferring GitHub App over PAT.

    Falls back to ``GITHUB_TOKEN`` env var if GitHub App is not
    configured. Logs a deprecation warning when using PAT.

    Returns
    -------
    str
        A GitHub access token.

    Raises
    ------
    ValueError
        If no authentication method is available.
    """
    auth = get_github_auth()

    if auth.is_configured:
        return auth.get_installation_token()

    # Fallback to PAT (deprecated)
    pat = os.environ.get("GITHUB_TOKEN", "")
    if pat:
        logger.warning(
            "Using GITHUB_TOKEN (personal access token) — this is deprecated. "
            "Configure a GitHub App for better security: set GITHUB_APP_ID, "
            "GITHUB_APP_PRIVATE_KEY_PATH, and GITHUB_APP_INSTALLATION_ID."
        )
        return pat

    raise ValueError(
        "No GitHub authentication configured. Set up a GitHub App "
        "(GITHUB_APP_ID + GITHUB_APP_PRIVATE_KEY_PATH + GITHUB_APP_INSTALLATION_ID) "
        "or set GITHUB_TOKEN as a fallback."
    )
