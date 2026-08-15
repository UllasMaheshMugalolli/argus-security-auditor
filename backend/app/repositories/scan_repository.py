"""Scan repository module for PR-scoped scan lifecycles."""

from __future__ import annotations

import datetime
from typing import Any, Dict, List, Optional
import psycopg


def create_pr_scan(
    conn: psycopg.Connection,
    repo_id: int,
    pr_number: Optional[int] = None,
    base_sha: Optional[str] = None,
    head_sha: Optional[str] = None,
    commit_sha: Optional[str] = None,
    event_type: str = "pull_request",
    status: str = "queued",
) -> Dict[str, Any]:
    """Create a new scan record with PR context and lifecycle status."""
    now = datetime.datetime.now(datetime.timezone.utc)
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO scans
                (repo_id, pr_number, base_sha, head_sha, commit_sha, event_type, status, started_at)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING id, repo_id, pr_number, base_sha, head_sha, commit_sha, event_type, status, started_at
            """,
            (repo_id, pr_number, base_sha, head_sha, commit_sha, event_type, status, now),
        )
        row = cur.fetchone()
    conn.commit()
    return dict(row) if row else {}


def update_scan_status(
    conn: psycopg.Connection,
    scan_id: int,
    status: str,
    total_findings: Optional[int] = None,
    finished: bool = False,
) -> None:
    """Update status, total_findings, and optionally mark scan as finished."""
    now = datetime.datetime.now(datetime.timezone.utc) if finished else None
    with conn.cursor() as cur:
        if finished:
            cur.execute(
                """
                UPDATE scans
                SET status = %s,
                    total_findings = COALESCE(%s, total_findings),
                    finished_at = %s
                WHERE id = %s
                """,
                (status, total_findings, now, scan_id),
            )
        else:
            cur.execute(
                """
                UPDATE scans
                SET status = %s,
                    total_findings = COALESCE(%s, total_findings)
                WHERE id = %s
                """,
                (status, total_findings, scan_id),
            )
    conn.commit()
