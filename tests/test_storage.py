"""Tests for the Argus storage abstraction (agents/storage.py)."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
from unittest.mock import MagicMock, patch

import pytest

from agents.storage import (
    LocalStorageBackend,
    build_scan_storage_prefix,
    get_storage,
    package_finding_artifacts,
    reset_storage,
)


# ---------------------------------------------------------------------------
# LocalStorageBackend tests
# ---------------------------------------------------------------------------

class TestLocalStorageBackend:
    """Tests for the local filesystem storage backend."""

    def setup_method(self):
        """Create a temp directory for each test."""
        self.temp_dir = tempfile.mkdtemp(prefix="argus_test_storage_")
        self.storage = LocalStorageBackend(root_dir=self.temp_dir)

    def teardown_method(self):
        """Clean up the temp directory."""
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_upload_and_download(self):
        """Upload and download round-trip works."""
        data = b"hello, world!"
        key = "test/file.txt"
        self.storage.upload(key, data)
        result = self.storage.download(key)
        assert result == data

    def test_upload_json_and_download_json(self):
        """JSON round-trip works."""
        obj = {"scan_id": 42, "findings": ["sqli", "xss"]}
        key = "test/meta.json"
        self.storage.upload_json(key, obj)
        result = self.storage.download_json(key)
        assert result == obj

    def test_exists(self):
        """exists() returns True for uploaded keys, False otherwise."""
        assert not self.storage.exists("nonexistent/key.txt")
        self.storage.upload("exists/test.bin", b"data")
        assert self.storage.exists("exists/test.bin")

    def test_delete(self):
        """delete() removes the file and returns True."""
        self.storage.upload("delete/me.txt", b"data")
        assert self.storage.exists("delete/me.txt")
        result = self.storage.delete("delete/me.txt")
        assert result is True
        assert not self.storage.exists("delete/me.txt")

    def test_delete_nonexistent(self):
        """delete() on missing key returns True (idempotent)."""
        result = self.storage.delete("nonexistent/key.txt")
        assert result is True

    def test_list_keys(self):
        """list_keys() returns all keys under a prefix."""
        self.storage.upload("prefix/a.txt", b"a")
        self.storage.upload("prefix/b.txt", b"b")
        self.storage.upload("other/c.txt", b"c")

        keys = self.storage.list_keys("prefix")
        assert len(keys) == 2
        assert "prefix/a.txt" in keys
        assert "prefix/b.txt" in keys

    def test_list_keys_empty_prefix(self):
        """list_keys() on nonexistent prefix returns empty list."""
        keys = self.storage.list_keys("nonexistent/prefix")
        assert keys == []

    def test_generate_signed_url(self):
        """In local mode, signed URL is a file:// URI."""
        self.storage.upload("url/test.txt", b"data")
        url = self.storage.generate_signed_url("url/test.txt")
        assert url.startswith("file://")

    def test_generate_signed_url_missing_file(self):
        """Signed URL for missing file raises FileNotFoundError."""
        with pytest.raises(FileNotFoundError):
            self.storage.generate_signed_url("missing/file.txt")

    def test_download_missing_file(self):
        """Download missing file raises FileNotFoundError."""
        with pytest.raises(FileNotFoundError):
            self.storage.download("missing/file.txt")

    def test_metadata_sidecar(self):
        """Upload with metadata creates a sidecar .meta.json file."""
        self.storage.upload("meta/test.txt", b"data", metadata={"source": "test"})
        meta_path = os.path.join(self.temp_dir, "meta", "test.txt.meta.json")
        assert os.path.isfile(meta_path)
        with open(meta_path, encoding="utf-8") as fh:
            meta = json.load(fh)
        assert meta["source"] == "test"

    def test_path_traversal_prevented(self):
        """Keys with '..' are sanitized."""
        self.storage.upload("../../etc/passwd", b"not really")
        # Should NOT write outside the root
        assert not os.path.exists("/etc/passwd_test")
        # Should be stored safely
        assert self.storage.exists("etc/passwd")


# ---------------------------------------------------------------------------
# Helper function tests
# ---------------------------------------------------------------------------

class TestBuildScanStoragePrefix:
    """Tests for build_scan_storage_prefix()."""

    def test_basic_prefix(self):
        prefix = build_scan_storage_prefix("https://github.com/owner/repo")
        assert prefix.startswith("scans/")
        assert prefix.endswith("/")

    def test_same_repo_same_prefix(self):
        p1 = build_scan_storage_prefix("https://github.com/owner/repo", "abc123")
        p2 = build_scan_storage_prefix("https://github.com/owner/repo", "abc123")
        assert p1 == p2

    def test_different_commits_different_prefix(self):
        p1 = build_scan_storage_prefix("https://github.com/owner/repo", "abc123")
        p2 = build_scan_storage_prefix("https://github.com/owner/repo", "def456")
        assert p1 != p2

    def test_includes_scan_id(self):
        prefix = build_scan_storage_prefix("https://github.com/owner/repo", "HEAD", scan_id=42)
        assert "scan_42" in prefix


class TestPackageFindingArtifacts:
    """Tests for package_finding_artifacts()."""

    def setup_method(self):
        self.temp_dir = tempfile.mkdtemp(prefix="argus_test_pkg_")

    def teardown_method(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_packages_small_file(self):
        """Files under 500 lines are stored in full."""
        # Create a test source file
        src = os.path.join(self.temp_dir, "vuln.py")
        with open(src, "w") as fh:
            for i in range(50):
                fh.write(f"line_{i} = {i}\n")

        finding = {
            "file_path": "vuln.py",
            "start_line": 10,
            "end_line": 12,
            "check_id": "test-sqli",
            "severity": "ERROR",
            "message": "SQL injection",
            "snippet": "execute(query)",
        }

        artifacts = package_finding_artifacts(self.temp_dir, finding)
        assert len(artifacts) >= 2  # file content + finding.json
        assert "finding.json" in artifacts
        assert any("vuln.py" in k for k in artifacts)

    def test_packages_finding_metadata(self):
        """Finding metadata JSON includes expected fields."""
        src = os.path.join(self.temp_dir, "app.py")
        with open(src, "w") as fh:
            fh.write("print('hello')\n")

        finding = {
            "file_path": "app.py",
            "start_line": 1,
            "end_line": 1,
            "check_id": "test-rule",
            "severity": "WARNING",
            "message": "Test finding",
        }

        artifacts = package_finding_artifacts(self.temp_dir, finding)
        meta = json.loads(artifacts["finding.json"].decode("utf-8"))
        assert meta["check_id"] == "test-rule"
        assert meta["start_line"] == 1

    def test_missing_file_returns_empty(self):
        """Missing source file produces no artifacts."""
        finding = {"file_path": "nonexistent.py", "start_line": 1, "end_line": 1}
        artifacts = package_finding_artifacts(self.temp_dir, finding)
        assert artifacts == {}

    def test_no_path_returns_empty(self):
        """Finding with no file_path produces no artifacts."""
        finding = {"start_line": 1, "end_line": 1}
        artifacts = package_finding_artifacts(self.temp_dir, finding)
        assert artifacts == {}


# ---------------------------------------------------------------------------
# Factory tests
# ---------------------------------------------------------------------------

class TestGetStorage:
    """Tests for the get_storage() factory."""

    def setup_method(self):
        reset_storage()

    def teardown_method(self):
        reset_storage()

    @patch.dict(os.environ, {"STORAGE_MODE": "local"}, clear=False)
    def test_default_local(self):
        storage = get_storage()
        assert isinstance(storage, LocalStorageBackend)

    @patch.dict(os.environ, {"STORAGE_MODE": "cloud", "STORAGE_ACCESS_KEY": "", "STORAGE_SECRET_KEY": ""}, clear=False)
    def test_cloud_fallback_to_local(self):
        """Cloud mode without credentials falls back to local."""
        storage = get_storage()
        assert isinstance(storage, LocalStorageBackend)

    @patch.dict(os.environ, {"STORAGE_MODE": "local"}, clear=False)
    def test_singleton(self):
        """get_storage() returns the same instance."""
        s1 = get_storage()
        s2 = get_storage()
        assert s1 is s2
