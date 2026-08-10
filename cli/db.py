"""Postgres persistence layer for Argus.

All database interactions go through this module so the rest of the
codebase stays decoupled from SQL details.
"""

from __future__ import annotations

import datetime
from typing import Any, Dict, List, Optional

import psycopg
from psycopg.rows import dict_row

from cli.models import Finding


# ---------------------------------------------------------------------------
# URL helpers
# ---------------------------------------------------------------------------

def normalize_database_url(url: str) -> str:
    """Convert ``postgres://`` scheme to ``postgresql://`` for psycopg."""
    if url.startswith("postgres://"):
        return "postgresql://" + url[len("postgres://"):]
    return url


# ---------------------------------------------------------------------------
# Connection
# ---------------------------------------------------------------------------

def get_connection(database_url: str) -> psycopg.Connection:
    """Open a new psycopg connection using *database_url*.

    The URL is normalized first (``postgres://`` → ``postgresql://``).
    """
    url = normalize_database_url(database_url)
    return psycopg.connect(url, row_factory=dict_row)


# ---------------------------------------------------------------------------
# Schema management
# ---------------------------------------------------------------------------

_SCHEMA_SQL = """\
CREATE TABLE IF NOT EXISTS repositories (
    id          SERIAL PRIMARY KEY,
    path        TEXT UNIQUE NOT NULL,
    created_at  TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS rules (
    id          SERIAL PRIMARY KEY,
    rule_id     TEXT UNIQUE NOT NULL,
    severity    TEXT DEFAULT 'INFO'
);

CREATE TABLE IF NOT EXISTS scans (
    id              SERIAL PRIMARY KEY,
    repo_id         INT REFERENCES repositories(id),
    started_at      TIMESTAMPTZ NOT NULL,
    finished_at     TIMESTAMPTZ,
    total_findings  INT DEFAULT 0
);

CREATE TABLE IF NOT EXISTS findings (
    id          SERIAL PRIMARY KEY,
    scan_id     INT REFERENCES scans(id) ON DELETE CASCADE,
    rule_db_id  INT REFERENCES rules(id),
    file_path   TEXT,
    start_line  INT,
    end_line    INT,
    message     TEXT,
    severity    TEXT,
    snippet     TEXT
);

CREATE TABLE IF NOT EXISTS analysis_results (
    id                  SERIAL PRIMARY KEY,
    finding_id          INT REFERENCES findings(id) ON DELETE CASCADE,
    provider            TEXT NOT NULL,
    model               TEXT,
    plausibility_score  REAL,
    is_true_positive    BOOLEAN,
    explanation         TEXT,
    suggested_fix       TEXT,
    analyzed_at         TIMESTAMPTZ DEFAULT NOW(),
    UNIQUE(finding_id, provider)
);

CREATE TABLE IF NOT EXISTS agent_traces (
    id              SERIAL PRIMARY KEY,
    analysis_id     INT REFERENCES analysis_results(id) ON DELETE CASCADE,
    step_number     INT NOT NULL,
    action          TEXT,
    input_summary   TEXT,
    output_summary  TEXT,
    created_at      TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS verification_results (
    id                  SERIAL PRIMARY KEY,
    finding_id          INT REFERENCES findings(id) ON DELETE CASCADE,
    poc_script          TEXT NOT NULL,
    status              TEXT NOT NULL,
    output_log          TEXT,
    execution_time_ms   REAL,
    executed_at         TIMESTAMPTZ DEFAULT NOW(),
    UNIQUE(finding_id)
);

CREATE TABLE IF NOT EXISTS fix_patches (
    id              SERIAL PRIMARY KEY,
    finding_id      INT REFERENCES findings(id) ON DELETE CASCADE,
    provider        TEXT NOT NULL,
    original_code   TEXT,
    fixed_code      TEXT,
    unified_diff    TEXT NOT NULL,
    explanation     TEXT,
    status          TEXT NOT NULL,
    branch_name     TEXT,
    commit_hash     TEXT,
    pr_url          TEXT,
    created_at      TIMESTAMPTZ DEFAULT NOW(),
    UNIQUE(finding_id, provider)
);

CREATE TABLE IF NOT EXISTS scan_artifacts (
    id              SERIAL PRIMARY KEY,
    scan_id         INT REFERENCES scans(id) ON DELETE CASCADE,
    finding_id      INT REFERENCES findings(id) ON DELETE CASCADE,
    artifact_type   TEXT NOT NULL,
    storage_key     TEXT NOT NULL,
    size_bytes      BIGINT,
    uploaded_at     TIMESTAMPTZ DEFAULT NOW(),
    expires_at      TIMESTAMPTZ,
    status          TEXT DEFAULT 'active'
);

DO $$ BEGIN
    ALTER TABLE repositories ADD COLUMN auto_open_fix_pr BOOLEAN DEFAULT FALSE;
EXCEPTION WHEN duplicate_column THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE findings ADD COLUMN status TEXT DEFAULT 'open';
EXCEPTION WHEN duplicate_column THEN NULL;
END $$;

DO $$ BEGIN
    ALTER TABLE scans ADD COLUMN commit_sha TEXT;
EXCEPTION WHEN duplicate_column THEN NULL;
END $$;
"""


def init_schema(conn: psycopg.Connection) -> None:
    """Create the Argus tables if they don't already exist."""
    with conn.cursor() as cur:
        cur.execute(_SCHEMA_SQL)
    conn.commit()


# ---------------------------------------------------------------------------
# Upserts
# ---------------------------------------------------------------------------

def upsert_repository(conn: psycopg.Connection, repo_path: str) -> int:
    """Insert or look up a repository by *repo_path*. Return its id."""
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO repositories (path) VALUES (%s)
            ON CONFLICT (path) DO UPDATE SET path = EXCLUDED.path
            RETURNING id
            """,
            (repo_path,),
        )
        row = cur.fetchone()
    conn.commit()
    return row["id"]


def upsert_rule(conn: psycopg.Connection, rule_id: str, severity: str = "INFO") -> int:
    """Insert or look up a rule by its Semgrep *rule_id*. Return its DB id."""
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO rules (rule_id, severity) VALUES (%s, %s)
            ON CONFLICT (rule_id) DO UPDATE SET severity = EXCLUDED.severity
            RETURNING id
            """,
            (rule_id, severity),
        )
        row = cur.fetchone()
    conn.commit()
    return row["id"]


# ---------------------------------------------------------------------------
# Scan CRUD
# ---------------------------------------------------------------------------

def insert_scan(
    conn: psycopg.Connection,
    repo_id: int,
    started_at: datetime.datetime,
    finished_at: Optional[datetime.datetime],
    total_findings: int,
) -> int:
    """Insert a scan record and return its id."""
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO scans (repo_id, started_at, finished_at, total_findings)
            VALUES (%s, %s, %s, %s)
            RETURNING id
            """,
            (repo_id, started_at, finished_at, total_findings),
        )
        row = cur.fetchone()
    conn.commit()
    return row["id"]


def delete_scan(conn: psycopg.Connection, scan_id: int) -> bool:
    """Delete a scan by id. Cascades to findings, verifications, analyses, fixes, artifacts."""
    with conn.cursor() as cur:
        cur.execute("DELETE FROM scans WHERE id = %s RETURNING id", (scan_id,))
        deleted = cur.fetchone()
    conn.commit()
    return bool(deleted)



def insert_finding(
    conn: psycopg.Connection,
    scan_id: int,
    rule_db_id: int,
    file_path: str,
    start_line: int,
    end_line: int,
    message: str,
    severity: str,
    snippet: str,
) -> int:
    """Insert a single finding row and return its id."""
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO findings
                (scan_id, rule_db_id, file_path, start_line, end_line,
                 message, severity, snippet)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING id
            """,
            (scan_id, rule_db_id, file_path, start_line, end_line,
             message, severity, snippet),
        )
        row = cur.fetchone()
    conn.commit()
    return row["id"]


# ---------------------------------------------------------------------------
# Query helpers
# ---------------------------------------------------------------------------

def list_scans(conn: psycopg.Connection) -> List[Dict[str, Any]]:
    """Return all scans, most recent first."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT s.id, r.path AS repo_path,
                   s.started_at, s.finished_at, s.total_findings
            FROM scans s
            JOIN repositories r ON r.id = s.repo_id
            ORDER BY s.id DESC
            """
        )
        return cur.fetchall()


def list_findings(
    conn: psycopg.Connection, scan_id: int
) -> List[Dict[str, Any]]:
    """Return all findings for a given *scan_id*."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT f.id, f.file_path, f.start_line, f.end_line,
                   f.message, f.severity, f.snippet,
                   ru.rule_id AS check_id
            FROM findings f
            LEFT JOIN rules ru ON ru.id = f.rule_db_id
            WHERE f.scan_id = %s
            ORDER BY f.file_path, f.start_line
            """,
            (scan_id,),
        )
        return cur.fetchall()


def get_scan(conn: psycopg.Connection, scan_id: int) -> Optional[Dict[str, Any]]:
    """Return a single scan by id, or None."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT s.id, r.path AS repo_path,
                   s.started_at, s.finished_at, s.total_findings
            FROM scans s
            JOIN repositories r ON r.id = s.repo_id
            WHERE s.id = %s
            """,
            (scan_id,),
        )
        return cur.fetchone()


def count_findings(conn: psycopg.Connection, scan_id: int) -> int:
    """Return the number of findings for *scan_id*."""
    with conn.cursor() as cur:
        cur.execute(
            "SELECT COUNT(*) AS cnt FROM findings WHERE scan_id = %s",
            (scan_id,),
        )
        row = cur.fetchone()
        return row["cnt"] if row else 0


# ---------------------------------------------------------------------------
# Phase 2 — Analysis persistence
# ---------------------------------------------------------------------------

def insert_analysis_result(
    conn: psycopg.Connection,
    finding_id: int,
    provider: str,
    model: str,
    plausibility_score: float,
    is_true_positive: bool,
    explanation: str,
    suggested_fix: str,
) -> int:
    """Insert or update an analysis result for a finding. Return its id."""
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO analysis_results
                (finding_id, provider, model, plausibility_score,
                 is_true_positive, explanation, suggested_fix)
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (finding_id, provider) DO UPDATE SET
                model = EXCLUDED.model,
                plausibility_score = EXCLUDED.plausibility_score,
                is_true_positive = EXCLUDED.is_true_positive,
                explanation = EXCLUDED.explanation,
                suggested_fix = EXCLUDED.suggested_fix,
                analyzed_at = NOW()
            RETURNING id
            """,
            (finding_id, provider, model, plausibility_score,
             is_true_positive, explanation, suggested_fix),
        )
        row = cur.fetchone()
    conn.commit()
    return row["id"]


def insert_trace_step(
    conn: psycopg.Connection,
    analysis_id: int,
    step_number: int,
    action: str,
    input_summary: str,
    output_summary: str,
) -> int:
    """Insert a single agent trace step. Return its id."""
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO agent_traces
                (analysis_id, step_number, action, input_summary, output_summary)
            VALUES (%s, %s, %s, %s, %s)
            RETURNING id
            """,
            (analysis_id, step_number, action, input_summary, output_summary),
        )
        row = cur.fetchone()
    conn.commit()
    return row["id"]


def get_analysis_for_finding(
    conn: psycopg.Connection, finding_id: int
) -> List[Dict[str, Any]]:
    """Return all analysis results for a given finding."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, finding_id, provider, model,
                   plausibility_score, is_true_positive,
                   explanation, suggested_fix, analyzed_at
            FROM analysis_results
            WHERE finding_id = %s
            ORDER BY analyzed_at DESC
            """,
            (finding_id,),
        )
        return cur.fetchall()


def list_analyses_for_scan(
    conn: psycopg.Connection, scan_id: int
) -> List[Dict[str, Any]]:
    """Return all analyses for findings belonging to *scan_id*."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT ar.id, ar.finding_id, f.file_path, f.start_line,
                   ru.rule_id AS check_id,
                   ar.provider, ar.model,
                   ar.plausibility_score, ar.is_true_positive,
                   ar.explanation, ar.suggested_fix, ar.analyzed_at
            FROM analysis_results ar
            JOIN findings f ON f.id = ar.finding_id
            LEFT JOIN rules ru ON ru.id = f.rule_db_id
            WHERE f.scan_id = %s
            ORDER BY ar.plausibility_score DESC
            """,
            (scan_id,),
        )
        return cur.fetchall()


def get_trace_steps(
    conn: psycopg.Connection, analysis_id: int
) -> List[Dict[str, Any]]:
    """Return all trace steps for an analysis."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, step_number, action, input_summary,
                   output_summary, created_at
            FROM agent_traces
            WHERE analysis_id = %s
            ORDER BY step_number
            """,
            (analysis_id,),
        )
        return cur.fetchall()


# ---------------------------------------------------------------------------
# Phase 3 — Verification persistence
# ---------------------------------------------------------------------------

def insert_verification_result(
    conn: psycopg.Connection,
    finding_id: int,
    poc_script: str,
    status: str,
    output_log: str,
    execution_time_ms: float,
) -> int:
    """Insert or update a verification result. Return its id."""
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO verification_results
                (finding_id, poc_script, status, output_log, execution_time_ms)
            VALUES (%s, %s, %s, %s, %s)
            ON CONFLICT (finding_id) DO UPDATE SET
                poc_script = EXCLUDED.poc_script,
                status = EXCLUDED.status,
                output_log = EXCLUDED.output_log,
                execution_time_ms = EXCLUDED.execution_time_ms,
                executed_at = NOW()
            RETURNING id
            """,
            (finding_id, poc_script, status, output_log, execution_time_ms),
        )
        row = cur.fetchone()
    conn.commit()
    return row["id"]


def get_verification_for_finding(
    conn: psycopg.Connection, finding_id: int
) -> List[Dict[str, Any]]:
    """Return verification result for a finding."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, finding_id, poc_script, status, output_log,
                   execution_time_ms, executed_at
            FROM verification_results
            WHERE finding_id = %s
            """,
            (finding_id,),
        )
        return cur.fetchall()


def list_verifications_for_scan(
    conn: psycopg.Connection, scan_id: int
) -> List[Dict[str, Any]]:
    """Return all verifications for findings belonging to *scan_id*."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT vr.id, vr.finding_id, f.file_path, f.start_line,
                   ru.rule_id AS check_id,
                   vr.status, vr.execution_time_ms, vr.executed_at,
                   vr.output_log
            FROM verification_results vr
            JOIN findings f ON f.id = vr.finding_id
            LEFT JOIN rules ru ON ru.id = f.rule_db_id
            WHERE f.scan_id = %s
            ORDER BY vr.executed_at DESC
            """,
            (scan_id,),
        )
        return cur.fetchall()


# ---------------------------------------------------------------------------
# Phase 4 — Fix patches persistence
# ---------------------------------------------------------------------------

def insert_fix_patch(
    conn: psycopg.Connection,
    finding_id: int,
    provider: str,
    original_code: str,
    fixed_code: str,
    unified_diff: str,
    explanation: str,
    status: str,
    branch_name: str = "",
    commit_hash: str = "",
    pr_url: str = "",
) -> int:
    """Insert or update a fix patch. Return its id."""
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO fix_patches
                (finding_id, provider, original_code, fixed_code,
                 unified_diff, explanation, status,
                 branch_name, commit_hash, pr_url)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (finding_id, provider) DO UPDATE SET
                original_code = EXCLUDED.original_code,
                fixed_code = EXCLUDED.fixed_code,
                unified_diff = EXCLUDED.unified_diff,
                explanation = EXCLUDED.explanation,
                status = EXCLUDED.status,
                branch_name = EXCLUDED.branch_name,
                commit_hash = EXCLUDED.commit_hash,
                pr_url = EXCLUDED.pr_url,
                created_at = NOW()
            RETURNING id
            """,
            (finding_id, provider, original_code, fixed_code,
             unified_diff, explanation, status,
             branch_name, commit_hash, pr_url),
        )
        row = cur.fetchone()
    conn.commit()
    return row["id"]


def get_fix_for_finding(
    conn: psycopg.Connection, finding_id: int
) -> List[Dict[str, Any]]:
    """Return fix patches for a finding."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, finding_id, provider, original_code, fixed_code,
                   unified_diff, explanation, status,
                   branch_name, commit_hash, pr_url, created_at
            FROM fix_patches
            WHERE finding_id = %s
            """,
            (finding_id,),
        )
        return cur.fetchall()


def list_fixes_for_scan(
    conn: psycopg.Connection, scan_id: int
) -> List[Dict[str, Any]]:
    """Return all fix patches for findings belonging to *scan_id*."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT fp.id, fp.finding_id, f.file_path, f.start_line,
                   ru.rule_id AS check_id,
                   fp.provider, fp.status, fp.branch_name,
                   fp.commit_hash, fp.pr_url, fp.explanation,
                   fp.created_at
            FROM fix_patches fp
            JOIN findings f ON f.id = fp.finding_id
            LEFT JOIN rules ru ON ru.id = f.rule_db_id
            WHERE f.scan_id = %s
            ORDER BY fp.created_at DESC
            """,
            (scan_id,),
        )
        return cur.fetchall()


# ---------------------------------------------------------------------------
# Scan artifacts persistence
# ---------------------------------------------------------------------------

def insert_scan_artifact(
    conn: psycopg.Connection,
    scan_id: int,
    finding_id: Optional[int],
    artifact_type: str,
    storage_key: str,
    size_bytes: int,
    expires_at: Optional[datetime.datetime] = None,
) -> int:
    """Insert a scan artifact record. Return its id."""
    with conn.cursor() as cur:
        cur.execute(
            """
            INSERT INTO scan_artifacts
                (scan_id, finding_id, artifact_type, storage_key,
                 size_bytes, expires_at)
            VALUES (%s, %s, %s, %s, %s, %s)
            RETURNING id
            """,
            (scan_id, finding_id, artifact_type, storage_key,
             size_bytes, expires_at),
        )
        row = cur.fetchone()
    conn.commit()
    return row["id"]


def list_artifacts_for_scan(
    conn: psycopg.Connection, scan_id: int
) -> List[Dict[str, Any]]:
    """Return all active artifacts for a scan."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT id, scan_id, finding_id, artifact_type,
                   storage_key, size_bytes, uploaded_at, expires_at, status
            FROM scan_artifacts
            WHERE scan_id = %s AND status = 'active'
            ORDER BY uploaded_at DESC
            """,
            (scan_id,),
        )
        return cur.fetchall()


def get_artifact_by_key(
    conn: psycopg.Connection, storage_key: str
) -> Optional[Dict[str, Any]]:
    """Return an artifact record by its storage key."""
    with conn.cursor() as cur:
        cur.execute(
            """
            SELECT sa.*, s.repo_id
            FROM scan_artifacts sa
            JOIN scans s ON s.id = sa.scan_id
            WHERE sa.storage_key = %s AND sa.status = 'active'
            """,
            (storage_key,),
        )
        return cur.fetchone()


# ---------------------------------------------------------------------------
# Finding status updates
# ---------------------------------------------------------------------------

def update_finding_status(
    conn: psycopg.Connection,
    finding_id: int,
    status: str,
) -> None:
    """Update the status of a finding."""
    with conn.cursor() as cur:
        cur.execute(
            "UPDATE findings SET status = %s WHERE id = %s",
            (status, finding_id),
        )
    conn.commit()


# ---------------------------------------------------------------------------
# Scan commit SHA
# ---------------------------------------------------------------------------

def update_scan_commit_sha(
    conn: psycopg.Connection,
    scan_id: int,
    commit_sha: str,
) -> None:
    """Store the commit SHA scanned."""
    with conn.cursor() as cur:
        cur.execute(
            "UPDATE scans SET commit_sha = %s WHERE id = %s",
            (commit_sha, scan_id),
        )
    conn.commit()


# ---------------------------------------------------------------------------
# Repository settings
# ---------------------------------------------------------------------------

def get_repo_settings(
    conn: psycopg.Connection, repo_id: int
) -> Optional[Dict[str, Any]]:
    """Return repository settings."""
    with conn.cursor() as cur:
        cur.execute(
            "SELECT id, path, auto_open_fix_pr, created_at FROM repositories WHERE id = %s",
            (repo_id,),
        )
        return cur.fetchone()


def update_repo_settings(
    conn: psycopg.Connection,
    repo_id: int,
    auto_open_fix_pr: Optional[bool] = None,
) -> None:
    """Update repository settings."""
    updates: List[str] = []
    values: List[Any] = []

    if auto_open_fix_pr is not None:
        updates.append("auto_open_fix_pr = %s")
        values.append(auto_open_fix_pr)

    if not updates:
        return

    values.append(repo_id)
    sql = f"UPDATE repositories SET {', '.join(updates)} WHERE id = %s"
    with conn.cursor() as cur:
        cur.execute(sql, tuple(values))
    conn.commit()
