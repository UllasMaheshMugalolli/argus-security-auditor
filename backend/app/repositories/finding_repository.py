"""Finding repository module for fingerprinted findings and user decisions."""

from __future__ import annotations

import hashlib
from typing import Any, Dict, List, Optional
import psycopg


def calculate_fingerprint(
    repo_id: int,
    file_path: str,
    rule_id: str,
    normalized_code: str,
    start_line: int,
) -> str:
    """Calculate SHA256 fingerprint for finding deduplication across scans."""
    raw = f"{repo_id}:{file_path}:{rule_id}:{normalized_code.strip()}:{start_line}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def record_finding_decision(
    conn: psycopg.Connection,
    finding_id: int,
    user_id: Optional[int],
    decision: str,
    reason: Optional[str] = None,
) -> Dict[str, Any]:
    """Record user decision on a finding (confirmed, dismissed, false_positive, etc.)."""
    valid_decisions = {"confirmed", "dismissed", "false_positive", "accepted_risk", "fixed", "wont_fix"}
    if decision not in valid_decisions:
        raise ValueError(f"Invalid decision: {decision}. Must be one of {valid_decisions}")

    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO finding_decisions (finding_id, user_id, decision, reason)
            VALUES (%s, %s, %s, %s)
            RETURNING id, finding_id, user_id, decision, reason, created_at
            """,
            (finding_id, user_id, decision, reason),
        )
        dec_row = cur.fetchone()

        # Also update finding status column
        cur.execute(
            "UPDATE findings SET status = %s WHERE id = %s",
            (decision, finding_id),
        )

    conn.commit()
    return dict(dec_row) if dec_row else {}


def get_finding_decisions(conn: psycopg.Connection, finding_id: int) -> List[Dict[str, Any]]:
    """Fetch decision history for a finding."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT fd.*, u.login AS user_login
            FROM finding_decisions fd
            LEFT JOIN users u ON u.id = fd.user_id
            WHERE fd.finding_id = %s
            ORDER BY fd.created_at DESC
            """,
            (finding_id,),
        )
        return [dict(r) for r in cur.fetchall()]
