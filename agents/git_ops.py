"""Git & GitHub operations for Argus Fix Agent.

Handles local Git branch management, patch application, committing,
pushing, and opening GitHub Pull Requests via PyGithub.
"""

from __future__ import annotations

import logging
import os
import re
import subprocess
import time
from dataclasses import dataclass
from typing import Optional

from agents.token_redactor import scrub_url

logger = logging.getLogger("argus.git_ops")


def _scrub_stderr(stderr: str) -> str:
    """Remove any tokens from git stderr output before logging."""
    return scrub_url(stderr) if stderr else ""


@dataclass
class PRResult:
    """Result of a GitHub Pull Request creation."""

    pr_url: str
    pr_number: int
    branch_name: str
    commit_hash: str


# ---------------------------------------------------------------------------
# Local Git helpers
# ---------------------------------------------------------------------------

def _run_git(args: list[str], cwd: str) -> subprocess.CompletedProcess:
    """Run a git command and return the result."""
    return subprocess.run(
        ["git"] + args,
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=30,
    )


def is_git_repo(path: str) -> bool:
    """Check if *path* is inside a Git repository."""
    result = _run_git(["rev-parse", "--is-inside-work-tree"], cwd=path)
    return result.returncode == 0 and "true" in result.stdout.strip()


def get_current_branch(repo_path: str) -> str:
    """Return the name of the currently checked-out branch."""
    result = _run_git(["rev-parse", "--abbrev-ref", "HEAD"], cwd=repo_path)
    return result.stdout.strip() if result.returncode == 0 else "main"


def get_remote_url(repo_path: str) -> str:
    """Return the remote origin URL."""
    result = _run_git(["remote", "get-url", "origin"], cwd=repo_path)
    return result.stdout.strip() if result.returncode == 0 else ""


def parse_github_repo(remote_url: str) -> Optional[tuple[str, str]]:
    """Extract (owner, repo) from a GitHub remote URL.

    Supports HTTPS, authenticated HTTPS, and SSH formats:
    - https://github.com/owner/repo.git
    - https://token@github.com/owner/repo.git
    - git@github.com:owner/repo.git
    """
    # HTTPS / Authenticated HTTPS
    m = re.match(r"https?://(?:[^@]+@)?github\.com/([^/]+)/([^/]+?)(?:\.git)?$", remote_url)
    if m:
        return m.group(1), m.group(2)
    # SSH
    m = re.match(r"git@github\.com:([^/]+)/([^/]+?)(?:\.git)?$", remote_url)
    if m:
        return m.group(1), m.group(2)
    return None


def create_fix_branch(repo_path: str, branch_name: str) -> bool:
    """Create and checkout a new branch. If branch exists, delete it first."""
    _run_git(["branch", "-D", branch_name], cwd=repo_path)
    result = _run_git(["checkout", "-b", branch_name], cwd=repo_path)
    if result.returncode != 0:
        logger.error(
            "Failed to create branch '%s' in '%s': %s",
            branch_name, repo_path, _scrub_stderr(result.stderr),
        )
    return result.returncode == 0


def apply_fix_to_file(
    repo_path: str,
    relative_file_path: str,
    original_code: str,
    fixed_code: str,
) -> bool:
    """Apply a fix by replacing original_code with fixed_code in the file.

    Returns True if the replacement succeeded.
    """
    abs_path = os.path.join(repo_path, relative_file_path)
    if not os.path.isfile(abs_path):
        return False

    try:
        with open(abs_path, "r", encoding="utf-8", errors="replace") as fh:
            content = fh.read()

        if original_code not in content:
            return False

        new_content = content.replace(original_code, fixed_code, 1)

        with open(abs_path, "w", encoding="utf-8") as fh:
            fh.write(new_content)

        return True
    except OSError:
        return False


def stage_and_commit(
    repo_path: str,
    file_path: str,
    commit_message: str,
) -> Optional[str]:
    """Stage a file and commit. Return the commit hash or None on failure."""
    stage = _run_git(["add", file_path], cwd=repo_path)
    if stage.returncode != 0:
        logger.error("Git stage failed: %s", _scrub_stderr(stage.stderr))
        return None

    commit = _run_git(["commit", "-m", commit_message], cwd=repo_path)
    if commit.returncode != 0:
        logger.error("Git commit failed: %s", _scrub_stderr(commit.stderr))
        return None

    # Get the commit hash
    rev = _run_git(["rev-parse", "HEAD"], cwd=repo_path)
    return rev.stdout.strip() if rev.returncode == 0 else None


def push_branch(repo_path: str, branch_name: str, github_token: Optional[str] = None) -> tuple[bool, str]:
    """Push a branch to origin. Return (success, error_message).

    Uses ``x-access-token`` format for authenticated HTTPS push,
    which works with both GitHub App installation tokens and PATs.
    """
    if github_token:
        remote = get_remote_url(repo_path)
        gh_info = parse_github_repo(remote)
        if gh_info:
            owner, repo = gh_info
            auth_url = f"https://x-access-token:{github_token}@github.com/{owner}/{repo}.git"
            _run_git(["remote", "set-url", "origin", auth_url], cwd=repo_path)
    result = _run_git(["push", "-u", "origin", branch_name], cwd=repo_path)
    if result.returncode != 0:
        # IMPORTANT: scrub tokens from error output before logging
        err = _scrub_stderr(result.stderr)
        logger.error("Git push failed for branch '%s': %s", branch_name, err)
        return False, err
    return True, ""


def checkout_branch(repo_path: str, branch_name: str) -> bool:
    """Checkout an existing branch. Return True on success."""
    result = _run_git(["checkout", branch_name], cwd=repo_path)
    return result.returncode == 0


def reset_repository(repo_path: str, branch_name: str) -> bool:
    """Force checkout branch and hard reset to clean state."""
    _run_git(["checkout", "-f", branch_name], cwd=repo_path)
    res = _run_git(["reset", "--hard"], cwd=repo_path)
    return res.returncode == 0


def delete_local_branch(repo_path: str, branch_name: str) -> bool:
    """Delete a local branch. Return True on success."""
    result = _run_git(["branch", "-D", branch_name], cwd=repo_path)
    return result.returncode == 0


def build_commit_message(
    finding_check_id: str,
    file_path: str,
    line: int,
    explanation: str,
    severity: str,
) -> str:
    """Build a structured commit message for a security fix."""
    return (
        f"fix({finding_check_id}): auto-patch {file_path}:{line}\n"
        f"\n"
        f"Severity: {severity}\n"
        f"Rule: {finding_check_id}\n"
        f"Location: {file_path}:{line}\n"
        f"\n"
        f"{explanation}\n"
        f"\n"
        f"Generated by Argus Security Auditor"
    )


# ---------------------------------------------------------------------------
# GitHub PR creation via PyGithub
# ---------------------------------------------------------------------------

def open_pull_request(
    github_token: str,
    owner: str,
    repo_name: str,
    branch_name: str,
    base_branch: str,
    title: str,
    body: str,
) -> PRResult:
    """Create a Pull Request on GitHub.

    Parameters
    ----------
    github_token:
        GitHub Personal Access Token with ``repo`` scope.
    owner:
        Repository owner (user or org).
    repo_name:
        Repository name.
    branch_name:
        Head branch (the fix branch).
    base_branch:
        Base branch to merge into (e.g. ``main``).
    title:
        PR title.
    body:
        PR body (markdown with evidence).

    Returns
    -------
    PRResult
    """
    from github import Github

    g = Github(github_token)
    repo = g.get_repo(f"{owner}/{repo_name}")

    pr = repo.create_pull(
        title=title,
        body=body,
        head=branch_name,
        base=base_branch,
    )

    return PRResult(
        pr_url=pr.html_url,
        pr_number=pr.number,
        branch_name=branch_name,
        commit_hash="",
    )


def build_pr_body(
    finding_check_id: str,
    file_path: str,
    line: int,
    severity: str,
    message: str,
    analysis_explanation: str,
    verification_status: str,
    unified_diff: str,
    fix_explanation: str,
    exploit_log_url: str = "",
) -> str:
    """Build a rich GitHub PR body with evidence.

    Parameters
    ----------
    exploit_log_url:
        Signed URL to the sandbox execution log (from object storage).
        If provided, linked instead of embedding raw exploit code.
    """
    evidence_section = ""
    if exploit_log_url:
        evidence_section = f"\n### Exploit Evidence\n[View sandbox execution log]({exploit_log_url}) (link expires in 1 hour)\n"

    return f"""\
## \U0001f6e1\ufe0f Argus Security Fix

> \u26a0\ufe0f **This is an AI-generated fix.** Please review carefully before merging.

### Finding
| Field | Value |
|---|---|
| **Rule** | `{finding_check_id}` |
| **Severity** | `{severity}` |
| **File** | `{file_path}:{line}` |
| **Message** | {message} |

### LLM Analysis
{analysis_explanation}

### Verification Status
`{verification_status}`
{evidence_section}
### Fix Applied
{fix_explanation}

### Diff
```diff
{unified_diff}
```

---
*Generated by [Argus](https://github.com/) \u2014 AI-Assisted Security Auditor*
"""


# ---------------------------------------------------------------------------
# Idempotent PR check
# ---------------------------------------------------------------------------

def check_existing_fix_pr(
    github_token: str,
    owner: str,
    repo_name: str,
    branch_name: str,
) -> Optional[dict]:
    """Check if a PR already exists for this fix branch.

    Returns
    -------
    dict or None
        PR info dict (number, state, html_url) if found, else None.
    """
    try:
        from github import Github
        g = Github(github_token)
        repo = g.get_repo(f"{owner}/{repo_name}")

        # Search for PRs with this head branch
        pulls = repo.get_pulls(state="all", head=f"{owner}:{branch_name}")
        for pr in pulls:
            return {
                "number": pr.number,
                "state": pr.state,
                "html_url": pr.html_url,
                "merged": pr.merged if hasattr(pr, 'merged') else False,
            }
    except Exception as exc:
        logger.warning("Could not check for existing PR: %s", exc)

    return None


# ---------------------------------------------------------------------------
# PR creation with retry + backoff
# ---------------------------------------------------------------------------

def open_pull_request_with_retry(
    github_token: str,
    owner: str,
    repo_name: str,
    branch_name: str,
    base_branch: str,
    title: str,
    body: str,
    max_retries: int = 3,
    backoff_factor: float = 2.0,
) -> PRResult:
    """Create a Pull Request on GitHub with retry + exponential backoff.

    Handles rate limits (429), network errors, and branch name collisions.
    Checks for existing PRs first (idempotency).

    Parameters
    ----------
    max_retries:
        Maximum number of retry attempts on transient errors.
    backoff_factor:
        Multiplier for exponential backoff between retries.
    """
    # Idempotency check: don't open duplicate PRs
    existing = check_existing_fix_pr(github_token, owner, repo_name, branch_name)
    if existing:
        if existing["state"] == "open":
            logger.info(
                "PR already exists for branch '%s': %s",
                branch_name, existing["html_url"],
            )
            return PRResult(
                pr_url=existing["html_url"],
                pr_number=existing["number"],
                branch_name=branch_name,
                commit_hash="",
            )
        if existing.get("merged"):
            logger.info(
                "Fix already merged for branch '%s': %s",
                branch_name, existing["html_url"],
            )
            return PRResult(
                pr_url=existing["html_url"],
                pr_number=existing["number"],
                branch_name=branch_name,
                commit_hash="",
            )

    last_exc: Optional[Exception] = None
    for attempt in range(max_retries):
        try:
            result = open_pull_request(
                github_token, owner, repo_name,
                branch_name, base_branch, title, body,
            )
            return result
        except Exception as exc:
            last_exc = exc
            # Check if it's a rate limit or transient error
            exc_str = str(exc).lower()
            if "rate limit" in exc_str or "429" in exc_str or "502" in exc_str:
                wait = backoff_factor ** attempt
                logger.warning(
                    "PR creation rate-limited/transient error (attempt %d/%d), "
                    "retrying in %.1fs: %s",
                    attempt + 1, max_retries, wait, exc,
                )
                time.sleep(wait)
            elif "already exists" in exc_str or "422" in exc_str:
                # Branch name collision — PR may have been created between check and now
                logger.warning("PR may already exist: %s", exc)
                raise
            else:
                # Non-retryable error
                raise

    raise RuntimeError(
        f"Failed to create PR after {max_retries} attempts: {last_exc}"
    )


# ---------------------------------------------------------------------------
# Access verification gate
# ---------------------------------------------------------------------------

def verify_access_before_action(
    owner: str,
    repo_name: str,
) -> bool:
    """Verify GitHub App installation access before destructive actions.

    Should be called before push, PR creation, or exploit verification.
    Falls back to True if GitHub App is not configured (PAT mode).

    Returns
    -------
    bool
        True if access is confirmed, False if revoked.
    """
    try:
        from agents.github_app import get_github_auth
        auth = get_github_auth()
        if not auth.is_configured:
            return True  # PAT mode — no access check possible
        return auth.verify_repo_access(owner, repo_name)
    except Exception as exc:
        logger.warning(
            "Access verification failed for %s/%s: %s",
            owner, repo_name, exc,
        )
        return False

