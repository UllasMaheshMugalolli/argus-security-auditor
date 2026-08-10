"""Cloud object storage abstraction for Argus.

Provides two backends:
- **S3StorageBackend**: S3-compatible (AWS S3 / Cloudflare R2) for production.
- **LocalStorageBackend**: Local filesystem for dev/testing without cloud credentials.

Usage::

    from agents.storage import get_storage
    storage = get_storage()
    storage.upload("orgs/1/repos/2/scans/abc123/findings/f1.json", data)
    url = storage.generate_signed_url("orgs/1/repos/2/scans/abc123/findings/f1.json")
"""

from __future__ import annotations

import hashlib
import json
import logging
import os
import shutil
import time
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import quote

logger = logging.getLogger("argus.storage")


# ---------------------------------------------------------------------------
# Abstract base
# ---------------------------------------------------------------------------

class StorageBackend(ABC):
    """Abstract storage backend for scan artifacts."""

    @abstractmethod
    def upload(
        self,
        key: str,
        data: bytes,
        metadata: Optional[Dict[str, str]] = None,
        content_type: str = "application/octet-stream",
    ) -> str:
        """Upload data to storage under *key*. Return the storage key."""
        ...

    @abstractmethod
    def download(self, key: str) -> bytes:
        """Download data from storage by *key*."""
        ...

    @abstractmethod
    def generate_signed_url(self, key: str, expiry_seconds: int = 3600) -> str:
        """Generate a time-limited access URL for *key*."""
        ...

    @abstractmethod
    def delete(self, key: str) -> bool:
        """Delete an object by *key*. Return True if deleted."""
        ...

    @abstractmethod
    def list_keys(self, prefix: str) -> List[str]:
        """List all keys under *prefix*."""
        ...

    @abstractmethod
    def exists(self, key: str) -> bool:
        """Check if *key* exists in storage."""
        ...

    # ---- convenience helpers ----

    def upload_json(
        self,
        key: str,
        obj: Any,
        metadata: Optional[Dict[str, str]] = None,
    ) -> str:
        """Serialize *obj* as JSON and upload."""
        data = json.dumps(obj, indent=2, default=str).encode("utf-8")
        return self.upload(key, data, metadata=metadata, content_type="application/json")

    def download_json(self, key: str) -> Any:
        """Download and deserialize JSON."""
        data = self.download(key)
        return json.loads(data.decode("utf-8"))


# ---------------------------------------------------------------------------
# S3/R2 backend
# ---------------------------------------------------------------------------

class S3StorageBackend(StorageBackend):
    """S3-compatible storage backend (AWS S3 / Cloudflare R2).

    Configuration via environment variables:
    - STORAGE_ENDPOINT: S3 endpoint URL (required for R2)
    - STORAGE_BUCKET: bucket name
    - STORAGE_ACCESS_KEY: access key ID
    - STORAGE_SECRET_KEY: secret access key
    - STORAGE_REGION: region (default: ``auto``)

    Enforces:
    - Server-side encryption (AES256) on all uploads
    - Bucket access only via signed URLs (no public access)
    """

    def __init__(
        self,
        endpoint_url: Optional[str] = None,
        bucket: Optional[str] = None,
        access_key: Optional[str] = None,
        secret_key: Optional[str] = None,
        region: Optional[str] = None,
    ) -> None:
        import boto3
        from botocore.config import Config as BotoConfig

        self._endpoint = endpoint_url or os.environ.get("STORAGE_ENDPOINT", "")
        self._bucket = bucket or os.environ.get("STORAGE_BUCKET", "argus-artifacts")
        self._region = region or os.environ.get("STORAGE_REGION", "auto")

        ak = access_key or os.environ.get("STORAGE_ACCESS_KEY", "")
        sk = secret_key or os.environ.get("STORAGE_SECRET_KEY", "")

        if not ak or not sk:
            raise ValueError(
                "S3 storage requires STORAGE_ACCESS_KEY and STORAGE_SECRET_KEY. "
                "Set STORAGE_MODE=local to use local filesystem instead."
            )

        boto_config = BotoConfig(
            retries={"max_attempts": 3, "mode": "adaptive"},
            connect_timeout=10,
            read_timeout=30,
        )

        client_kwargs: Dict[str, Any] = {
            "service_name": "s3",
            "aws_access_key_id": ak,
            "aws_secret_access_key": sk,
            "region_name": self._region,
            "config": boto_config,
        }
        if self._endpoint:
            client_kwargs["endpoint_url"] = self._endpoint

        self._client = boto3.client(**client_kwargs)
        self._ensure_bucket_config()

    def _ensure_bucket_config(self) -> None:
        """Verify bucket exists and encryption is enabled."""
        try:
            self._client.head_bucket(Bucket=self._bucket)
        except Exception as exc:
            logger.warning("Could not verify bucket '%s': %s", self._bucket, exc)
            return

        # Ensure server-side encryption is enabled
        try:
            self._client.put_bucket_encryption(
                Bucket=self._bucket,
                ServerSideEncryptionConfiguration={
                    "Rules": [
                        {
                            "ApplyServerSideEncryptionByDefault": {
                                "SSEAlgorithm": "AES256",
                            },
                            "BucketKeyEnabled": True,
                        }
                    ]
                },
            )
            logger.info("Bucket encryption confirmed for '%s'", self._bucket)
        except Exception as exc:
            # R2 may not support this API — encryption is on by default
            logger.debug("Could not set bucket encryption (may be default): %s", exc)

        # Block public access
        try:
            self._client.put_public_access_block(
                Bucket=self._bucket,
                PublicAccessBlockConfiguration={
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                },
            )
        except Exception as exc:
            logger.debug("Could not set public access block: %s", exc)

    def upload(
        self,
        key: str,
        data: bytes,
        metadata: Optional[Dict[str, str]] = None,
        content_type: str = "application/octet-stream",
    ) -> str:
        put_kwargs: Dict[str, Any] = {
            "Bucket": self._bucket,
            "Key": key,
            "Body": data,
            "ContentType": content_type,
            "ServerSideEncryption": "AES256",
        }
        if metadata:
            put_kwargs["Metadata"] = metadata

        self._client.put_object(**put_kwargs)
        logger.info("Uploaded %d bytes to s3://%s/%s", len(data), self._bucket, key)
        return key

    def download(self, key: str) -> bytes:
        resp = self._client.get_object(Bucket=self._bucket, Key=key)
        data = resp["Body"].read()
        logger.debug("Downloaded %d bytes from s3://%s/%s", len(data), self._bucket, key)
        return data

    def generate_signed_url(self, key: str, expiry_seconds: int = 3600) -> str:
        url = self._client.generate_presigned_url(
            "get_object",
            Params={"Bucket": self._bucket, "Key": key},
            ExpiresIn=expiry_seconds,
        )
        return url

    def delete(self, key: str) -> bool:
        try:
            self._client.delete_object(Bucket=self._bucket, Key=key)
            logger.info("Deleted s3://%s/%s", self._bucket, key)
            return True
        except Exception as exc:
            logger.warning("Failed to delete s3://%s/%s: %s", self._bucket, key, exc)
            return False

    def list_keys(self, prefix: str) -> List[str]:
        keys: List[str] = []
        paginator = self._client.get_paginator("list_objects_v2")
        for page in paginator.paginate(Bucket=self._bucket, Prefix=prefix):
            for obj in page.get("Contents", []):
                keys.append(obj["Key"])
        return keys

    def exists(self, key: str) -> bool:
        try:
            self._client.head_object(Bucket=self._bucket, Key=key)
            return True
        except Exception:
            return False


# ---------------------------------------------------------------------------
# Local filesystem backend (dev/testing)
# ---------------------------------------------------------------------------

class LocalStorageBackend(StorageBackend):
    """Local filesystem storage backend for development and testing.

    Stores files under a configurable root directory. "Signed URLs"
    are just ``file://`` paths (no real access control — dev only).
    """

    def __init__(self, root_dir: Optional[str] = None) -> None:
        self._root = Path(
            root_dir
            or os.environ.get("LOCAL_STORAGE_DIR", "")
            or os.path.join(
                os.path.abspath(os.path.join(os.path.dirname(__file__), "..")),
                "workspace",
                "artifacts",
            )
        )
        self._root.mkdir(parents=True, exist_ok=True)
        logger.info("Local storage backend: %s", self._root)

    def _key_path(self, key: str) -> Path:
        """Resolve a storage key to a local filesystem path."""
        # Sanitize key to prevent path traversal
        safe_key = key.replace("..", "").lstrip("/").lstrip("\\")
        return self._root / safe_key

    def upload(
        self,
        key: str,
        data: bytes,
        metadata: Optional[Dict[str, str]] = None,
        content_type: str = "application/octet-stream",
    ) -> str:
        path = self._key_path(key)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)

        # Store metadata as a sidecar JSON file
        if metadata:
            meta_path = path.with_suffix(path.suffix + ".meta.json")
            meta_path.write_text(
                json.dumps(metadata, indent=2), encoding="utf-8"
            )

        logger.info("Stored %d bytes to %s", len(data), path)
        return key

    def download(self, key: str) -> bytes:
        path = self._key_path(key)
        if not path.is_file():
            raise FileNotFoundError(f"Artifact not found: {key}")
        return path.read_bytes()

    def generate_signed_url(self, key: str, expiry_seconds: int = 3600) -> str:
        path = self._key_path(key)
        if not path.is_file():
            raise FileNotFoundError(f"Artifact not found: {key}")
        # In local mode, return a file:// URL (no real signing)
        return path.as_uri()

    def delete(self, key: str) -> bool:
        path = self._key_path(key)
        try:
            if path.is_file():
                path.unlink()
            meta = path.with_suffix(path.suffix + ".meta.json")
            if meta.is_file():
                meta.unlink()
            logger.info("Deleted local artifact: %s", key)
            return True
        except OSError as exc:
            logger.warning("Failed to delete local artifact %s: %s", key, exc)
            return False

    def list_keys(self, prefix: str) -> List[str]:
        base = self._key_path(prefix)
        if not base.exists():
            return []
        keys: List[str] = []
        root_str = str(self._root)
        for path in base.rglob("*"):
            if path.is_file() and not path.name.endswith(".meta.json"):
                rel = str(path.relative_to(self._root)).replace("\\", "/")
                keys.append(rel)
        return keys

    def exists(self, key: str) -> bool:
        return self._key_path(key).is_file()


# ---------------------------------------------------------------------------
# Artifact packaging helpers
# ---------------------------------------------------------------------------

def package_finding_artifacts(
    repo_path: str,
    finding: Dict[str, Any],
    context_lines: int = 20,
) -> Dict[str, bytes]:
    """Package the files relevant to a finding for storage.

    Returns a dict of ``{relative_key: file_bytes}`` containing:
    - The finding's source file (or a snippet if the file is very large)
    - Immediate context around the finding lines

    Does NOT include full ``.git`` history or unrelated files.
    """
    artifacts: Dict[str, bytes] = {}

    file_path = finding.get("file_path", "") or finding.get("path", "")
    if not file_path:
        return artifacts

    # Resolve absolute path
    abs_path = file_path
    if not os.path.isabs(file_path):
        abs_path = os.path.join(repo_path, file_path)

    if not os.path.isfile(abs_path):
        return artifacts

    start_line = finding.get("start_line", 0)
    end_line = finding.get("end_line", 0)

    try:
        with open(abs_path, "r", encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except OSError:
        return artifacts

    total_lines = len(lines)

    # If the file is small (< 500 lines), store the whole thing
    if total_lines < 500:
        content = "".join(lines)
        artifacts[f"files/{os.path.basename(file_path)}"] = content.encode("utf-8")
    else:
        # Store only the relevant context window
        ctx_start = max(0, start_line - context_lines - 1)
        ctx_end = min(total_lines, end_line + context_lines)
        snippet = "".join(lines[ctx_start:ctx_end])
        artifacts[f"context/{os.path.basename(file_path)}"] = snippet.encode("utf-8")

    # Store finding metadata
    finding_meta = {
        "file_path": file_path,
        "start_line": start_line,
        "end_line": end_line,
        "total_file_lines": total_lines,
        "context_window": [
            max(0, start_line - context_lines),
            min(total_lines, end_line + context_lines),
        ],
        "check_id": finding.get("check_id", ""),
        "severity": finding.get("severity", ""),
        "message": finding.get("message", ""),
        "snippet": finding.get("snippet", ""),
    }
    artifacts["finding.json"] = json.dumps(finding_meta, indent=2).encode("utf-8")

    return artifacts


def build_scan_storage_prefix(
    repo_url: str,
    commit_sha: str = "HEAD",
    scan_id: Optional[int] = None,
) -> str:
    """Build the storage key prefix for a scan's artifacts.

    Format: ``scans/{repo_hash}/{commit_sha}/``
    """
    # Hash the repo URL to create a stable, short directory name
    repo_hash = hashlib.sha256(repo_url.encode("utf-8")).hexdigest()[:12]
    parts = ["scans", repo_hash, commit_sha]
    if scan_id is not None:
        parts.append(f"scan_{scan_id}")
    return "/".join(parts) + "/"


# ---------------------------------------------------------------------------
# Factory
# ---------------------------------------------------------------------------

_storage_instance: Optional[StorageBackend] = None


def get_storage() -> StorageBackend:
    """Return the configured storage backend (singleton).

    Reads ``STORAGE_MODE`` from environment:
    - ``cloud`` or ``s3``: use S3StorageBackend
    - ``local`` (default): use LocalStorageBackend
    """
    global _storage_instance
    if _storage_instance is not None:
        return _storage_instance

    mode = os.environ.get("STORAGE_MODE", "local").lower().strip()

    if mode in ("cloud", "s3", "r2"):
        try:
            _storage_instance = S3StorageBackend()
            logger.info("Using S3/R2 cloud storage backend")
        except Exception as exc:
            logger.warning(
                "Failed to initialize S3 backend, falling back to local: %s", exc
            )
            _storage_instance = LocalStorageBackend()
    else:
        _storage_instance = LocalStorageBackend()
        logger.info("Using local filesystem storage backend")

    return _storage_instance


def reset_storage() -> None:
    """Reset the singleton — used in tests."""
    global _storage_instance
    _storage_instance = None
