"""Database connection management for the FastAPI backend."""

from __future__ import annotations

import os
from typing import Generator

import psycopg
from psycopg.rows import dict_row

from cli.db import init_schema, normalize_database_url


def _get_database_url() -> str:
    """Read and normalize DATABASE_URL from environment or .env file."""
    try:
        from dotenv import load_dotenv
        load_dotenv()
    except ImportError:
        pass

    raw = os.environ.get("DATABASE_URL") or "postgresql://argus:argus@localhost:5432/argus"
    return normalize_database_url(raw)


def get_db() -> Generator[psycopg.Connection, None, None]:
    """Yield a psycopg connection for use as a FastAPI dependency.

    Used as ``Depends(get_db)`` in route functions.
    """
    conn = psycopg.connect(_get_database_url(), row_factory=dict_row, connect_timeout=5)
    try:
        yield conn
    finally:
        conn.close()


def ensure_schema() -> None:
    """Create the Argus tables on startup if they don't exist yet."""
    try:
        url = _get_database_url()
        conn = psycopg.connect(url, row_factory=dict_row, connect_timeout=5)
        init_schema(conn)
        conn.close()
    except Exception as exc:
        # Don't crash the app if DB isn't reachable yet (e.g. during tests)
        import logging
        logging.warning("Could not initialize DB schema on startup: %s", exc)
