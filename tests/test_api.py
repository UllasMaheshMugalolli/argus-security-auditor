"""API endpoint tests for the Argus FastAPI backend.

Uses FastAPI's TestClient (requires httpx). These tests mock the DB
dependency so they run without a real Postgres instance.
"""

import unittest
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from backend.app.main import app


class TestHealthEndpoint(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app, raise_server_exceptions=False)

    def test_health_returns_ok(self):
        resp = self.client.get("/health")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json(), {"status": "ok"})


class TestScansEndpoints(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app, raise_server_exceptions=False)

    @patch("backend.app.main.list_scans")
    @patch("backend.app.main.get_db")
    def test_list_scans_empty(self, mock_get_db, mock_list_scans):
        mock_conn = MagicMock()
        mock_get_db.return_value.__enter__ = MagicMock(return_value=mock_conn)
        mock_get_db.return_value.__exit__ = MagicMock(return_value=False)
        mock_list_scans.return_value = []

        # Override the dependency
        from backend.app.database import get_db as real_get_db

        def override_get_db():
            yield mock_conn

        app.dependency_overrides[real_get_db] = override_get_db
        try:
            resp = self.client.get("/scans")
            self.assertEqual(resp.status_code, 200)
            data = resp.json()
            self.assertEqual(data["count"], 0)
            self.assertEqual(data["scans"], [])
        finally:
            app.dependency_overrides.clear()

    @patch("backend.app.main.get_scan")
    def test_get_scan_not_found(self, mock_get_scan):
        mock_conn = MagicMock()
        mock_get_scan.return_value = None

        from backend.app.database import get_db as real_get_db

        def override_get_db():
            yield mock_conn

        app.dependency_overrides[real_get_db] = override_get_db
        try:
            resp = self.client.get("/scans/999")
            self.assertEqual(resp.status_code, 404)
        finally:
            app.dependency_overrides.clear()

    @patch("backend.app.main.get_scan")
    @patch("backend.app.main.list_findings")
    def test_get_findings_for_missing_scan(self, mock_list_findings, mock_get_scan):
        mock_conn = MagicMock()
        mock_get_scan.return_value = None

        from backend.app.database import get_db as real_get_db

        def override_get_db():
            yield mock_conn

        app.dependency_overrides[real_get_db] = override_get_db
        try:
            resp = self.client.get("/scans/999/findings")
            self.assertEqual(resp.status_code, 404)
        finally:
            app.dependency_overrides.clear()


    @patch("cli.db.delete_scan")
    @patch("backend.app.main.list_artifacts_for_scan")
    @patch("backend.app.main.get_scan")
    def test_delete_scan(self, mock_get_scan, mock_list_artifacts, mock_delete_scan):
        mock_conn = MagicMock()
        mock_get_scan.return_value = {"id": 1, "repo_path": "/tmp/test_repo"}
        mock_list_artifacts.return_value = []
        mock_delete_scan.return_value = True

        from backend.app.database import get_db as real_get_db

        def override_get_db():
            yield mock_conn

        app.dependency_overrides[real_get_db] = override_get_db
        try:
            resp = self.client.delete("/scans/1")
            self.assertEqual(resp.status_code, 200)
            self.assertEqual(resp.json(), {"status": "deleted", "scan_id": 1})
            mock_delete_scan.assert_called_once_with(mock_conn, 1)
        finally:
            app.dependency_overrides.clear()


if __name__ == "__main__":
    unittest.main()

