"""Evaluation metrics calculator for Argus.

Computes standard security auditor metrics:
- Precision: TP / (TP + FP)
- Recall: TP / (TP + FN)
- F1 Score: 2 * (P * R) / (P + R)
- Exploit Verification Rate: Confirmed Exploits / Total Candidate Exploits
- Fix Pass Rate: Successful Fixes / Total Attempted Fixes
- Mean Time To Remediate (MTTR): Average total pipeline execution time per finding
"""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class EvaluationMetrics:
    """Calculated metric scores for an evaluation run."""

    total_expected_vulnerabilities: int = 0
    total_detected_findings: int = 0

    true_positives: int = 0
    false_positives: int = 0
    false_negatives: int = 0

    precision: float = 0.0
    recall: float = 0.0
    f1_score: float = 0.0

    total_candidates_verified: int = 0
    total_confirmed_exploits: int = 0
    exploit_verification_rate: float = 0.0

    total_fixes_attempted: int = 0
    total_fixes_passed: int = 0
    fix_pass_rate: float = 0.0

    total_pipeline_time_seconds: float = 0.0
    mean_time_to_remediate_seconds: float = 0.0

    cwe_breakdown: Dict[str, Dict[str, int]] = field(default_factory=dict)

    def calculate(self) -> None:
        """Compute precision, recall, F1, and rate metrics."""
        # Precision
        denom_p = self.true_positives + self.false_positives
        self.precision = round(self.true_positives / denom_p, 4) if denom_p > 0 else 0.0

        # Recall
        denom_r = self.true_positives + self.false_negatives
        self.recall = round(self.true_positives / denom_r, 4) if denom_r > 0 else 0.0

        # F1
        denom_f1 = self.precision + self.recall
        self.f1_score = round(2 * (self.precision * self.recall) / denom_f1, 4) if denom_f1 > 0 else 0.0

        # Exploit Verification Rate
        self.exploit_verification_rate = (
            round(self.total_confirmed_exploits / self.total_candidates_verified, 4)
            if self.total_candidates_verified > 0 else 0.0
        )

        # Fix Pass Rate
        self.fix_pass_rate = (
            round(self.total_fixes_passed / self.total_fixes_attempted, 4)
            if self.total_fixes_attempted > 0 else 0.0
        )

        # MTTR
        total_items = max(self.total_detected_findings, 1)
        self.mean_time_to_remediate_seconds = round(self.total_pipeline_time_seconds / total_items, 2)

    def to_markdown(self) -> str:
        """Generate a formatted markdown report of the metrics."""
        return f"""\
# 📊 Argus Evaluation Report

## Summary Metrics
| Metric | Value |
|---|---|
| **Precision** | `{self.precision * 100:.1f}%` |
| **Recall** | `{self.recall * 100:.1f}%` |
| **F1 Score** | `{self.f1_score * 100:.1f}%` |
| **Exploit Verification Success Rate** | `{self.exploit_verification_rate * 100:.1f}%` |
| **Fix Pass Rate** | `{self.fix_pass_rate * 100:.1f}%` |
| **Mean Time to Remediate (MTTR)** | `{self.mean_time_to_remediate_seconds:.2f}s` |

## Detection Breakdown
- **True Positives (TP)**: {self.true_positives}
- **False Positives (FP)**: {self.false_positives}
- **False Negatives (FN)**: {self.false_negatives}
- **Total Expected Vulnerabilities**: {self.total_expected_vulnerabilities}
- **Total Detected Findings**: {self.total_detected_findings}

## Verification & Remediation Stats
- **Candidate Exploits Verified**: {self.total_candidates_verified}
- **Confirmed Exploits**: {self.total_confirmed_exploits}
- **Fixes Attempted**: {self.total_fixes_attempted}
- **Fixes Passed (Tests + PR)**: {self.total_fixes_passed}
- **Total Pipeline Execution Time**: {self.total_pipeline_time_seconds:.2f}s
"""

    def to_dict(self) -> Dict[str, Any]:
        """Convert metrics to dictionary."""
        return asdict(self)
