"""GitHub installation repository module for managing GitHub App installations."""

from __future__ import annotations

from typing import Any, Dict, Optional
import psycopg


def upsert_installation(
    conn: psycopg.Connection,
    installation_id: int,
    github_account_id: int,
    account_login: str,
    target_type: str = "User",
) -> Dict[str, Any]:
    """Insert or update a GitHub App installation record."""
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO github_installations
                (installation_id, github_account_id, account_login, target_type, revoked_at)
            VALUES (%s, %s, %s, %s, NULL)
            ON CONFLICT (installation_id) DO UPDATE SET
                github_account_id = EXCLUDED.github_account_id,
                account_login = EXCLUDED.account_login,
                target_type = EXCLUDED.target_type,
                revoked_at = NULL
            RETURNING id, installation_id, github_account_id, account_login, target_type, created_at
            """,
            (installation_id, github_account_id, account_login, target_type),
        )
        row = cur.fetchone()
    conn.commit()
    return dict(row) if row else {}


def revoke_installation(conn: psycopg.Connection, installation_id: int) -> bool:
    """Mark a GitHub App installation as revoked."""
    with conn.cursor() as cur:
        cur.execute(
            "UPDATE github_installations SET revoked_at = NOW() WHERE installation_id = %s RETURNING id",
            (installation_id,),
        )
        row = cur.fetchone()
    conn.commit()
    return bool(row)


def get_installation(conn: psycopg.Connection, installation_id: int) -> Optional[Dict[str, Any]]:
    """Get active installation details by installation_id."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, installation_id, github_account_id, account_login, target_type, created_at
            FROM github_installations
            WHERE installation_id = %s AND revoked_at IS NULL
            """,
            (installation_id,),
        )
        row = cur.fetchone()
        return dict(row) if row else None
