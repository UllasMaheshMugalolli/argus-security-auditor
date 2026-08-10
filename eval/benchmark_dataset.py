"""Ground truth dataset loader for Argus security evaluation.

Defines data classes and utilities for loading ground-truth vulnerability datasets
(e.g., OWASP Benchmark, synthetic test suites, or custom vulnerability benchmarks).
"""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from typing import List, Optional


@dataclass
class GroundTruthVulnerability:
    """A ground-truth vulnerability expectation in a benchmark file."""

    cwe_id: str
    file_path: str
    start_line: int
    end_line: int
    is_real_vulnerability: bool = True  # True if positive, False if intentional false-positive decoy
    category: str = "general"
    description: str = ""


@dataclass
class BenchmarkTestCase:
    """A single benchmark test case (repository or directory)."""

    test_id: str
    name: str
    repo_path: str  # Local path or GitHub URL
    commit_sha: str = "HEAD"
    expected_vulnerabilities: List[GroundTruthVulnerability] = field(default_factory=list)


class BenchmarkDataset:
    """Container for benchmark test cases."""

    def __init__(self, name: str, description: str = "") -> None:
        self.name = name
        self.description = description
        self.test_cases: List[BenchmarkTestCase] = []

    def add_test_case(self, test_case: BenchmarkTestCase) -> None:
        self.test_cases.append(test_case)

    def save_to_file(self, file_path: str) -> None:
        """Export dataset to JSON file."""
        data = {
            "name": self.name,
            "description": self.description,
            "test_cases": [
                {
                    "test_id": tc.test_id,
                    "name": tc.name,
                    "repo_path": tc.repo_path,
                    "commit_sha": tc.commit_sha,
                    "expected_vulnerabilities": [asdict(v) for v in tc.expected_vulnerabilities],
                }
                for tc in self.test_cases
            ],
        }
        os.makedirs(os.path.dirname(os.path.abspath(file_path)), exist_ok=True)
        with open(file_path, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)

    @classmethod
    def load_from_file(cls, file_path: str) -> BenchmarkDataset:
        """Load dataset from JSON file."""
        with open(file_path, "r", encoding="utf-8") as fh:
            data = json.load(fh)

        ds = cls(name=data.get("name", "Unnamed Benchmark"), description=data.get("description", ""))
        for tc_data in data.get("test_cases", []):
            vulns = [
                GroundTruthVulnerability(
                    cwe_id=v.get("cwe_id", "CWE-000"),
                    file_path=v.get("file_path", ""),
                    start_line=v.get("start_line", 0),
                    end_line=v.get("end_line", 0),
                    is_real_vulnerability=v.get("is_real_vulnerability", True),
                    category=v.get("category", "general"),
                    description=v.get("description", ""),
                )
                for v in tc_data.get("expected_vulnerabilities", [])
            ]
            ds.add_test_case(
                BenchmarkTestCase(
                    test_id=tc_data["test_id"],
                    name=tc_data.get("name", tc_data["test_id"]),
                    repo_path=tc_data["repo_path"],
                    commit_sha=tc_data.get("commit_sha", "HEAD"),
                    expected_vulnerabilities=vulns,
                )
            )
        return ds


def create_sample_benchmark() -> BenchmarkDataset:
    """Create a sample synthetic benchmark dataset for quick testing."""
    ds = BenchmarkDataset(
        name="Argus Synthetic Benchmark v1",
        description="Standardized synthetic test set covering SQLi, XSS, Command Injection, and Path Traversal.",
    )

    # Sample case 1: Vulnerable Flask App
    ds.add_test_case(
        BenchmarkTestCase(
            test_id="py-vuln-flask-01",
            name="Flask Vulnerable Handlers",
            repo_path="workspace/sample_repo",
            expected_vulnerabilities=[
                GroundTruthVulnerability(
                    cwe_id="CWE-89",
                    file_path="app.py",
                    start_line=11,
                    end_line=11,
                    is_real_vulnerability=True,
                    category="sqli",
                    description="Unsanitized raw SQL query in search route",
                ),
                GroundTruthVulnerability(
                    cwe_id="CWE-78",
                    file_path="utils.py",
                    start_line=6,
                    end_line=6,
                    is_real_vulnerability=True,
                    category="command_injection",
                    description="os.system call with unescaped shell parameter",
                ),
                GroundTruthVulnerability(
                    cwe_id="CWE-79",
                    file_path="views.py",
                    start_line=5,
                    end_line=5,
                    is_real_vulnerability=False,  # Decoy: safe escaped template
                    category="xss",
                    description="Escaped jinja template parameter (False Positive test)",
                ),
            ],
        )
    )

    return ds
