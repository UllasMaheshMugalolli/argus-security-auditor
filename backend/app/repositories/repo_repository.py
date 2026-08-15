"""Repository data access layer for multi-tenant repositories & repository configs."""

from __future__ import annotations

from typing import Any, Dict, List, Optional
import psycopg


def register_repository(
    conn: psycopg.Connection,
    path: str,
    github_repo_id: Optional[int] = None,
    installation_id: Optional[int] = None,
    owner: Optional[str] = None,
    name: Optional[str] = None,
    full_name: Optional[str] = None,
    default_branch: str = "main",
    enabled: bool = True,
    auto_open_fix_pr: bool = False,
) -> Dict[str, Any]:
    """Register or update a repository entity in Argus."""
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO repositories
                (path, github_repo_id, installation_id, owner, name, full_name, default_branch, enabled, auto_open_fix_pr)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (path) DO UPDATE SET
                github_repo_id = COALESCE(EXCLUDED.github_repo_id, repositories.github_repo_id),
                installation_id = COALESCE(EXCLUDED.installation_id, repositories.installation_id),
                owner = COALESCE(EXCLUDED.owner, repositories.owner),
                name = COALESCE(EXCLUDED.name, repositories.name),
                full_name = COALESCE(EXCLUDED.full_name, repositories.full_name),
                default_branch = EXCLUDED.default_branch,
                enabled = EXCLUDED.enabled,
                auto_open_fix_pr = EXCLUDED.auto_open_fix_pr
            RETURNING id, path, github_repo_id, installation_id, owner, name, full_name, default_branch, enabled, auto_open_fix_pr, created_at
            """,
            (path, github_repo_id, installation_id, owner, name, full_name, default_branch, enabled, auto_open_fix_pr),
        )
        row = cur.fetchone()
        repo = dict(row) if row else {}

        # Ensure matching repository_config row exists
        if repo and "id" in repo:
            cur.execute(
                """
                INSERT INTO repository_configs (repository_id, severity_floor, auto_fix_enabled)
                VALUES (%s, 'INFO', %s)
                ON CONFLICT (repository_id) DO NOTHING
                """,
                (repo["id"], auto_open_fix_pr),
            )

    conn.commit()
    return repo


def get_repository_by_full_name(conn: psycopg.Connection, full_name: str) -> Optional[Dict[str, Any]]:
    """Get repository entity by full_name e.g. 'owner/repo'."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT r.*, c.severity_floor, c.auto_fix_enabled
            FROM repositories r
            LEFT JOIN repository_configs c ON c.repository_id = r.id
            WHERE r.full_name = %s OR r.path = %s
            """,
            (full_name, full_name),
        )
        row = cur.fetchone()
        return dict(row) if row else None


def list_installation_repositories(conn: psycopg.Connection, installation_id: int) -> List[Dict[str, Any]]:
    """List repositories connected to a specific GitHub installation."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT r.*, c.severity_floor, c.auto_fix_enabled
            FROM repositories r
            LEFT JOIN repository_configs c ON c.repository_id = r.id
            WHERE r.installation_id = %s
            ORDER BY r.full_name
            """,
            (installation_id,),
        )
        return [dict(r) for r in cur.fetchall()]
