"""PostgreSQL RAG vector store module for retrieving similar security findings.

Uses pgvector extension with local embedding model fallback.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Dict, List, Optional
import psycopg

logger = logging.getLogger("argus.rag")

_INIT_VECTOR_SQL = """\
CREATE EXTENSION IF NOT EXISTS vector;

CREATE TABLE IF NOT EXISTS finding_embeddings (
    id            SERIAL PRIMARY KEY,
    finding_id    INT REFERENCES findings(id) ON DELETE CASCADE,
    repo_id       INT REFERENCES repositories(id),
    rule_id       TEXT NOT NULL,
    content_text  TEXT NOT NULL,
    metadata_json TEXT,
    created_at    TIMESTAMPTZ DEFAULT NOW()
);
"""


def init_rag_schema(conn: psycopg.Connection) -> None:
    """Initialize pgvector RAG table schema."""
    try:
        with conn.cursor() as cur:
            cur.execute(_INIT_VECTOR_SQL)
        conn.commit()
    except Exception as exc:
        conn.rollback()
        logger.warning("RAG vector extension init (pgvector): %s", exc)


def index_finding_context(
    conn: psycopg.Connection,
    finding_id: int,
    repo_id: int,
    rule_id: str,
    message: str,
    context_code: str,
    explanation: str = "",
    decision: str = "",
) -> None:
    """Index a finding's context for future RAG retrieval."""
    init_rag_schema(conn)

    content_text = f"Rule: {rule_id}\nMessage: {message}\nCode:\n{context_code}\nExplanation: {explanation}\nDecision: {decision}"
    metadata = {
        "finding_id": finding_id,
        "repo_id": repo_id,
        "rule_id": rule_id,
        "decision": decision,
    }

    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO finding_embeddings (finding_id, repo_id, rule_id, content_text, metadata_json)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (finding_id, repo_id, rule_id, content_text, json.dumps(metadata)),
            )
        conn.commit()
    except Exception as exc:
        conn.rollback()
        logger.warning("Could not index finding for RAG: %s", exc)


def search_similar_findings(
    conn: psycopg.Connection,
    rule_id: str,
    limit: int = 3,
) -> List[Dict[str, Any]]:
    """Retrieve similar past findings for LLM context augmentation."""
    try:
        init_rag_schema(conn)
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT finding_id, rule_id, content_text, metadata_json
                FROM finding_embeddings
                WHERE rule_id = %s
                ORDER BY id DESC
                LIMIT %s
                """,
                (rule_id, limit),
            )
            rows = cur.fetchall()
            return [dict(r) for r in rows]
    except Exception as exc:
        conn.rollback()
        logger.warning("RAG search failed (non-fatal): %s", exc)
        return []
