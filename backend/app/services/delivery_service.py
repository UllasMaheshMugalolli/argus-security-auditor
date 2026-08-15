"""GitHub Native Delivery Service for Check Runs, PR comments, and fix PRs.

Implements Stage 7 delivery:
- GitHub Check Runs API (Argus Security)
- Structured PR comment with scan summary
- PR comment posting via GitHub API
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional

import httpx

logger = logging.getLogger("argus.delivery")

_GITHUB_API = "https://api.github.com"


# ---------------------------------------------------------------------------
# GitHub Check Runs
# ---------------------------------------------------------------------------

def create_check_run(
    github_token: str,
    owner: str,
    repo_name: str,
    head_sha: str,
    status: str = "in_progress",
    title: str = "Argus Security",
    summary: str = "Scan in progress…",
) -> Optional[int]:
    """Create a new GitHub Check Run, returning the check_run_id."""
    if not github_token:
        return None
    try:
        resp = httpx.post(
            f"{_GITHUB_API}/repos/{owner}/{repo_name}/check-runs",
            headers={
                "Authorization": f"Bearer {github_token}",
                "Accept": "application/vnd.github+json",
            },
            json={
                "name": title,
                "head_sha": head_sha,
                "status": status,
                "output": {"title": title, "summary": summary},
            },
            timeout=10.0,
        )
        if resp.status_code in (200, 201):
            return resp.json().get("id")
    except Exception as exc:
        logger.warning("Could not create GitHub Check Run: %s", exc)
    return None


def update_check_run(
    github_token: str,
    owner: str,
    repo_name: str,
    check_run_id: int,
    status: str = "completed",
    conclusion: str = "success",
    title: str = "Argus Security",
    summary: str = "",
    annotations: Optional[List[Dict]] = None,
) -> bool:
    """Update an existing GitHub Check Run with conclusion and annotations."""
    if not github_token or not check_run_id:
        return False
    try:
        payload: Dict[str, Any] = {
            "status": status,
            "conclusion": conclusion,
            "output": {
                "title": title,
                "summary": summary,
            },
        }
        if annotations:
            payload["output"]["annotations"] = annotations[:50]  # GitHub cap

        resp = httpx.patch(
            f"{_GITHUB_API}/repos/{owner}/{repo_name}/check-runs/{check_run_id}",
            headers={
                "Authorization": f"Bearer {github_token}",
                "Accept": "application/vnd.github+json",
            },
            json=payload,
            timeout=10.0,
        )
        return resp.status_code in (200, 201)
    except Exception as exc:
        logger.warning("Could not update GitHub Check Run: %s", exc)
        return False


# ---------------------------------------------------------------------------
# PR Comments
# ---------------------------------------------------------------------------

def post_pr_comment(
    github_token: str,
    owner: str,
    repo_name: str,
    pr_number: int,
    body: str,
) -> bool:
    """Post a comment on a GitHub Pull Request."""
    if not github_token or not pr_number:
        return False
    try:
        resp = httpx.post(
            f"{_GITHUB_API}/repos/{owner}/{repo_name}/issues/{pr_number}/comments",
            headers={
                "Authorization": f"Bearer {github_token}",
                "Accept": "application/vnd.github+json",
            },
            json={"body": body},
            timeout=10.0,
        )
        return resp.status_code in (200, 201)
    except Exception as exc:
        logger.warning("Could not post PR comment: %s", exc)
        return False


# ---------------------------------------------------------------------------
# Comment body builders
# ---------------------------------------------------------------------------

def build_scan_summary_comment(
    total_candidates: int,
    plausible_count: int,
    confirmed_count: int,
    inconclusive_count: int,
    suppressed_count: int = 0,
    confirmed_findings: Optional[List[Dict]] = None,
    dashboard_url: str = "",
) -> str:
    """Build a structured markdown PR comment summarising the Argus scan."""
    lines = [
        "## \U0001f6e1\ufe0f Argus Security Scan\n",
        f"\u2705 {total_candidates} static candidates",
        f"\u2705 {plausible_count} plausible",
    ]

    if confirmed_count:
        lines.append(f"\U0001f534 {confirmed_count} confirmed vulnerabilit{'y' if confirmed_count == 1 else 'ies'}")
    else:
        lines.append(f"\u2705 0 confirmed vulnerabilities")

    if inconclusive_count:
        lines.append(f"\U0001f7e1 {inconclusive_count} inconclusive")

    if suppressed_count:
        lines.append(f"\u26aa {suppressed_count} suppressed")

    # Confirmed finding details
    if confirmed_findings:
        lines.append("\n### Confirmed\n")
        for cf in confirmed_findings:
            lines.append(f"**{cf.get('rule_id', 'unknown')}**")
            lines.append(f"`{cf.get('file_path', '?')}:{cf.get('start_line', '?')}`\n")
            lines.append(f"Confidence: {cf.get('confidence', 'High')}")
            lines.append(f"Evidence: {cf.get('evidence', 'Sandbox verified')}\n")

    if dashboard_url:
        lines.append(f"\n[View full results]({dashboard_url})")

    lines.append("\n---")
    lines.append("*Generated by [Argus](https://github.com/) \u2014 PR-Native Security Auditor*")

    return "\n".join(lines)


def build_check_run_summary(
    total_candidates: int,
    plausible_count: int,
    confirmed_count: int,
    inconclusive_count: int,
    fix_count: int = 0,
) -> str:
    """Build a concise summary string for the Check Run output."""
    parts = [
        f"{total_candidates} candidates",
        f"{plausible_count} plausible",
        f"{confirmed_count} confirmed",
        f"{inconclusive_count} inconclusive",
    ]
    if fix_count:
        parts.append(f"{fix_count} fix suggestion{'s' if fix_count != 1 else ''}")

    conclusion = "action_required" if confirmed_count else "success"
    return " | ".join(parts), conclusion


def build_check_annotations(findings: List[Dict]) -> List[Dict]:
    """Convert findings into GitHub Check Run annotation format."""
    annotations = []
    for f in findings:
        annotations.append({
            "path": f.get("file_path", ""),
            "start_line": f.get("start_line", 1),
            "end_line": f.get("end_line") or f.get("start_line", 1),
            "annotation_level": "warning" if f.get("severity") != "ERROR" else "failure",
            "message": f.get("message", "Security finding"),
            "title": f.get("rule_id", f.get("check_id", "argus")),
        })
    return annotations
