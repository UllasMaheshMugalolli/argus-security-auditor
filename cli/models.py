"""Data models for Argus scan results."""

from __future__ import annotations

import datetime
from dataclasses import dataclass, field
from typing import List, Optional


@dataclass
class Finding:
    """A single security finding reported by Semgrep."""

    check_id: str
    path: str
    start_line: int
    end_line: int
    message: str
    severity: str
    snippet: str = ""
    metadata: dict = field(default_factory=dict)

    def as_dict(self) -> dict:
        """Return a plain dict representation."""
        return {
            "check_id": self.check_id,
            "path": self.path,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "message": self.message,
            "severity": self.severity,
            "snippet": self.snippet,
        }


@dataclass
class ScanResult:
    """Aggregated result of a single Argus scan run."""

    repo_path: str
    started_at: datetime.datetime
    finished_at: Optional[datetime.datetime] = None
    findings: List[Finding] = field(default_factory=list)
    total_findings: int = 0
    scan_id: Optional[int] = None

    def finalize(self) -> None:
        """Mark the scan as finished and set the total count."""
        self.finished_at = datetime.datetime.now(datetime.timezone.utc)
        self.total_findings = len(self.findings)
