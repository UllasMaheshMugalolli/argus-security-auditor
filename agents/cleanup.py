"""Orphaned clone cleanup for Argus.

Provides a backstop cleanup sweep to remove temporary scan directories
that survived a crash (i.e., the ``finally`` block in the scan job
was not reached).

Run on startup or via cron::

    from agents.cleanup import cleanup_orphaned_clones
    cleanup_orphaned_clones()
"""

from __future__ import annotations

import logging
import os
import shutil
import tempfile
import time
from typing import List

logger = logging.getLogger("argus.cleanup")

# Argus temp directories use this prefix
TEMP_DIR_PREFIX = "argus_scan_"

# Maximum age (seconds) before an orphaned temp dir is considered stale
DEFAULT_MAX_AGE_SECONDS = 3600  # 1 hour


def find_orphaned_clones(
    max_age_seconds: int = DEFAULT_MAX_AGE_SECONDS,
) -> List[str]:
    """Find Argus temp directories that are older than *max_age_seconds*.

    Scans the system temp directory for directories matching the
    ``argus_scan_*`` prefix that are older than the threshold.

    Returns
    -------
    list[str]
        Absolute paths of orphaned directories.
    """
    temp_root = tempfile.gettempdir()
    orphaned: List[str] = []
    now = time.time()

    try:
        for entry in os.scandir(temp_root):
            if not entry.is_dir():
                continue
            if not entry.name.startswith(TEMP_DIR_PREFIX):
                continue

            try:
                stat = entry.stat()
                age = now - stat.st_mtime
                if age > max_age_seconds:
                    orphaned.append(entry.path)
            except OSError:
                # If we can't stat it, skip
                continue
    except OSError as exc:
        logger.warning("Could not scan temp directory %s: %s", temp_root, exc)

    return orphaned


def cleanup_orphaned_clones(
    max_age_seconds: int = DEFAULT_MAX_AGE_SECONDS,
    dry_run: bool = False,
) -> List[str]:
    """Remove orphaned Argus temp directories.

    Parameters
    ----------
    max_age_seconds:
        Only remove directories older than this threshold.
    dry_run:
        If True, list orphaned directories without deleting them.

    Returns
    -------
    list[str]
        Paths that were (or would have been) deleted.
    """
    orphaned = find_orphaned_clones(max_age_seconds=max_age_seconds)

    if not orphaned:
        logger.info("No orphaned scan directories found.")
        return []

    logger.info(
        "Found %d orphaned scan director%s.",
        len(orphaned),
        "y" if len(orphaned) == 1 else "ies",
    )

    deleted: List[str] = []
    for path in orphaned:
        if dry_run:
            logger.info("  [DRY RUN] Would delete: %s", path)
            deleted.append(path)
            continue

        try:
            shutil.rmtree(path, ignore_errors=False)
            logger.info("  Deleted orphaned directory: %s", path)
            deleted.append(path)
        except OSError as exc:
            logger.warning("  Failed to delete %s: %s", path, exc)

    return deleted


def cleanup_expired_artifacts(
    database_url: str,
    dry_run: bool = False,
) -> int:
    """Delete expired artifacts from storage and mark them in the DB.

    Scans the ``scan_artifacts`` table for rows where
    ``expires_at < NOW()`` and ``status = 'active'``, deletes the
    corresponding objects from storage, and sets ``status = 'expired'``.

    Parameters
    ----------
    database_url:
        Postgres connection URL.
    dry_run:
        If True, count expired artifacts without deleting them.

    Returns
    -------
    int
        Number of artifacts expired.
    """
    from agents.storage import get_storage
    from cli.db import get_connection

    conn = get_connection(database_url)
    storage = get_storage()
    count = 0

    try:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, storage_key
                FROM scan_artifacts
                WHERE status = 'active'
                  AND expires_at IS NOT NULL
                  AND expires_at < NOW()
                """
            )
            rows = cur.fetchall()

        for row in rows:
            artifact_id = row["id"]
            storage_key = row["storage_key"]

            if dry_run:
                logger.info("  [DRY RUN] Would expire artifact %d: %s", artifact_id, storage_key)
                count += 1
                continue

            # Delete from storage
            storage.delete(storage_key)

            # Mark as expired in DB
            with conn.cursor() as cur:
                cur.execute(
                    "UPDATE scan_artifacts SET status = 'expired' WHERE id = %s",
                    (artifact_id,),
                )
            conn.commit()
            count += 1
            logger.info("  Expired artifact %d: %s", artifact_id, storage_key)

    except Exception as exc:
        logger.error("Error during artifact cleanup: %s", exc)
    finally:
        conn.close()

    logger.info("Expired %d artifact(s).", count)
    return count
