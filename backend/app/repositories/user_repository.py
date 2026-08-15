"""User repository module for managing GitHub authenticated users."""

from __future__ import annotations

from typing import Any, Dict, Optional
import psycopg


def upsert_user(conn: psycopg.Connection, github_user_id: int, login: str) -> Dict[str, Any]:
    """Insert or update a user by GitHub User ID and return user record."""
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO users (github_user_id, login)
            VALUES (%s, %s)
            ON CONFLICT (github_user_id) DO UPDATE
                SET login = EXCLUDED.login
            RETURNING id, github_user_id, login, created_at
            """,
            (github_user_id, login),
        )
        row = cur.fetchone()
    conn.commit()
    return dict(row) if row else {}


def get_user_by_github_id(conn: psycopg.Connection, github_user_id: int) -> Optional[Dict[str, Any]]:
    """Fetch user by GitHub User ID."""
    with conn.cursor() as cur:
        cur.execute(
            "SELECT id, github_user_id, login, created_at FROM users WHERE github_user_id = %s",
            (github_user_id,),
        )
        row = cur.fetchone()
        return dict(row) if row else None
