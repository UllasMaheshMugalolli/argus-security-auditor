"""Database integration tests for Argus.

These tests require a running Postgres instance. Set DATABASE_URL to
point at a test database before running.

    $env:DATABASE_URL="postgresql://argus:argus@localhost:5432/argus"
    python -m pytest tests/test_db.py -v
"""

import os
import unittest

# Skip entire module if psycopg is not installed or DB is unreachable
try:
    import psycopg
    from psycopg.rows import dict_row
except ImportError:
    psycopg = None

from cli.db import (
    get_connection,
    init_schema,
    insert_finding,
    insert_scan,
    list_findings,
    list_scans,
    get_scan,
    upsert_repository,
    upsert_rule,
    normalize_database_url,
)
import datetime


def _db_url() -> str:
    url = os.environ.get("DATABASE_URL", "")
    if not url:
        return ""
    if "@postgres:" in url:
        url = url.replace("@postgres:", "@localhost:")
    return normalize_database_url(url)


@unittest.skipIf(psycopg is None, "psycopg not installed")
@unittest.skipIf(not os.environ.get("DATABASE_URL"), "DATABASE_URL not set")
class TestDatabaseIntegration(unittest.TestCase):
    """Integration tests that hit a real Postgres database."""

    @classmethod
    def setUpClass(cls):
        """Create tables once for the whole suite."""
        cls._url = _db_url()
        try:
            conn = psycopg.connect(
                cls._url, row_factory=dict_row, connect_timeout=5,
            )
            init_schema(conn)
            conn.close()
        except Exception as exc:
            raise unittest.SkipTest(f"Postgres not reachable at {cls._url}: {exc}")

    def setUp(self):
        self.conn = psycopg.connect(self._url, row_factory=dict_row)

    def tearDown(self):
        self.conn.close()

    # ---- tests ----

    def test_init_schema_creates_tables(self):
        """All four tables should exist after init_schema."""
        with self.conn.cursor() as cur:
            cur.execute(
                """
                SELECT table_name FROM information_schema.tables
                WHERE table_schema = 'public'
                  AND table_name IN ('repositories', 'rules', 'scans', 'findings')
                ORDER BY table_name
                """
            )
            tables = sorted(row["table_name"] for row in cur.fetchall())
        self.assertEqual(tables, ["findings", "repositories", "rules", "scans"])

    def test_upsert_repository_idempotent(self):
        """Inserting the same repo_path twice returns the same id."""
        path = f"test-repo-{id(self)}"
        id1 = upsert_repository(self.conn, path)
        id2 = upsert_repository(self.conn, path)
        self.assertEqual(id1, id2)

    def test_upsert_rule_idempotent(self):
        rule_id = f"test-rule-{id(self)}"
        id1 = upsert_rule(self.conn, rule_id, "ERROR")
        id2 = upsert_rule(self.conn, rule_id, "WARNING")
        self.assertEqual(id1, id2)

    def test_insert_and_list_scans(self):
        path = f"scan-test-repo-{id(self)}"
        repo_id = upsert_repository(self.conn, path)
        now = datetime.datetime.now(datetime.timezone.utc)
        scan_id = insert_scan(self.conn, repo_id, now, now, 0)
        self.assertIsInstance(scan_id, int)

        scans = list_scans(self.conn)
        ids = [s["id"] for s in scans]
        self.assertIn(scan_id, ids)

    def test_insert_and_list_findings(self):
        path = f"findings-test-repo-{id(self)}"
        repo_id = upsert_repository(self.conn, path)
        now = datetime.datetime.now(datetime.timezone.utc)
        scan_id = insert_scan(self.conn, repo_id, now, now, 1)

        rule_db_id = upsert_rule(self.conn, f"rule-{id(self)}", "ERROR")
        fid = insert_finding(
            self.conn,
            scan_id=scan_id,
            rule_db_id=rule_db_id,
            file_path="vuln.py",
            start_line=42,
            end_line=42,
            message="SQL injection",
            severity="ERROR",
            snippet="cursor.execute(query)",
        )
        self.assertIsInstance(fid, int)

        findings = list_findings(self.conn, scan_id)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["file_path"], "vuln.py")
        self.assertEqual(findings[0]["start_line"], 42)

    def test_get_scan_returns_none_for_missing(self):
        result = get_scan(self.conn, 999999)
        self.assertIsNone(result)


if __name__ == "__main__":
    unittest.main()
