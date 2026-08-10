"""Tests for the Argus cleanup sweep (agents/cleanup.py)."""

from __future__ import annotations

import os
import shutil
import tempfile
import time
from unittest.mock import patch

import pytest

from agents.cleanup import (
    TEMP_DIR_PREFIX,
    cleanup_orphaned_clones,
    find_orphaned_clones,
)


class TestFindOrphanedClones:
    """Tests for find_orphaned_clones()."""

    def test_finds_old_argus_dirs(self):
        """Detects argus_scan_* dirs older than threshold."""
        temp_dir = tempfile.mkdtemp(prefix=TEMP_DIR_PREFIX)
        try:
            # Set mtime to 2 hours ago
            old_time = time.time() - 7200
            os.utime(temp_dir, (old_time, old_time))

            orphaned = find_orphaned_clones(max_age_seconds=3600)
            assert temp_dir in orphaned
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def test_ignores_recent_dirs(self):
        """Does NOT flag recently created argus dirs."""
        temp_dir = tempfile.mkdtemp(prefix=TEMP_DIR_PREFIX)
        try:
            orphaned = find_orphaned_clones(max_age_seconds=3600)
            assert temp_dir not in orphaned
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def test_ignores_non_argus_dirs(self):
        """Does NOT flag temp dirs with other prefixes."""
        temp_dir = tempfile.mkdtemp(prefix="other_prefix_")
        try:
            old_time = time.time() - 7200
            os.utime(temp_dir, (old_time, old_time))

            orphaned = find_orphaned_clones(max_age_seconds=3600)
            assert temp_dir not in orphaned
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)


class TestCleanupOrphanedClones:
    """Tests for cleanup_orphaned_clones()."""

    def test_deletes_orphaned_dirs(self):
        """Removes orphaned argus_scan_* directories."""
        temp_dir = tempfile.mkdtemp(prefix=TEMP_DIR_PREFIX)
        old_time = time.time() - 7200
        os.utime(temp_dir, (old_time, old_time))

        # Create a file inside to verify recursive delete
        with open(os.path.join(temp_dir, "dummy.txt"), "w") as fh:
            fh.write("test")

        deleted = cleanup_orphaned_clones(max_age_seconds=3600)
        assert temp_dir in deleted
        assert not os.path.exists(temp_dir)

    def test_dry_run_does_not_delete(self):
        """Dry run lists dirs without deleting them."""
        temp_dir = tempfile.mkdtemp(prefix=TEMP_DIR_PREFIX)
        old_time = time.time() - 7200
        os.utime(temp_dir, (old_time, old_time))

        try:
            deleted = cleanup_orphaned_clones(max_age_seconds=3600, dry_run=True)
            assert temp_dir in deleted
            assert os.path.exists(temp_dir)  # NOT deleted
        finally:
            shutil.rmtree(temp_dir, ignore_errors=True)

    def test_empty_returns_empty(self):
        """No orphaned dirs → empty list returned."""
        # Use a very high threshold so nothing qualifies
        deleted = cleanup_orphaned_clones(max_age_seconds=999999)
        # Should not crash, should return list (possibly empty)
        assert isinstance(deleted, list)
