"""Tests for Evaluation Harness & Metrics (eval/benchmark_dataset.py, eval/metrics.py, eval/harness.py)."""

from __future__ import annotations

import json
import os
import shutil
import tempfile

import pytest

from eval.benchmark_dataset import (
    BenchmarkDataset,
    BenchmarkTestCase,
    GroundTruthVulnerability,
    create_sample_benchmark,
)
from eval.harness import EvaluationHarness, _is_matching_vulnerability
from eval.metrics import EvaluationMetrics


class TestBenchmarkDataset:
    """Tests for dataset loading, saving, and sample creation."""

    def setup_method(self):
        self.temp_dir = tempfile.mkdtemp(prefix="argus_eval_test_")

    def teardown_method(self):
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_sample_benchmark_creation(self):
        """create_sample_benchmark produces expected test cases."""
        ds = create_sample_benchmark()
        assert ds.name == "Argus Synthetic Benchmark v1"
        assert len(ds.test_cases) > 0

    def test_save_and_load_round_trip(self):
        """Saving and loading dataset JSON yields identical properties."""
        ds = BenchmarkDataset("Test Dataset", "Description")
        ds.add_test_case(
            BenchmarkTestCase(
                test_id="tc-1",
                name="Test Case 1",
                repo_path="path/to/repo",
                expected_vulnerabilities=[
                    GroundTruthVulnerability("CWE-89", "db.py", 10, 15, True, "sqli", "SQLi vuln"),
                ],
            )
        )

        file_path = os.path.join(self.temp_dir, "dataset.json")
        ds.save_to_file(file_path)

        loaded = BenchmarkDataset.load_from_file(file_path)
        assert loaded.name == "Test Dataset"
        assert len(loaded.test_cases) == 1
        tc = loaded.test_cases[0]
        assert tc.test_id == "tc-1"
        assert len(tc.expected_vulnerabilities) == 1
        assert tc.expected_vulnerabilities[0].cwe_id == "CWE-89"


class TestEvaluationMetrics:
    """Tests for metrics calculation."""

    def test_metrics_calculation_perfect_score(self):
        """Precision, Recall, F1 are 1.0 when TP > 0 and FP=0, FN=0."""
        m = EvaluationMetrics(
            total_expected_vulnerabilities=5,
            total_detected_findings=5,
            true_positives=5,
            false_positives=0,
            false_negatives=0,
            total_candidates_verified=5,
            total_confirmed_exploits=5,
            total_fixes_attempted=5,
            total_fixes_passed=5,
            total_pipeline_time_seconds=10.0,
        )
        m.calculate()
        assert m.precision == 1.0
        assert m.recall == 1.0
        assert m.f1_score == 1.0
        assert m.exploit_verification_rate == 1.0
        assert m.fix_pass_rate == 1.0
        assert m.mean_time_to_remediate_seconds == 2.0

    def test_metrics_calculation_partial_score(self):
        """Precision and recall correctly computed with FPs and FNs."""
        m = EvaluationMetrics(
            total_expected_vulnerabilities=10,
            total_detected_findings=10,
            true_positives=8,
            false_positives=2,
            false_negatives=2,
        )
        m.calculate()
        assert m.precision == 0.8  # 8 / (8 + 2)
        assert m.recall == 0.8     # 8 / (8 + 2)
        assert m.f1_score == 0.8

    def test_to_markdown_formatting(self):
        """Markdown output includes all core section headers and metric values."""
        m = EvaluationMetrics(true_positives=5, false_positives=1, false_negatives=0)
        m.calculate()
        report = m.to_markdown()
        assert "# 📊 Argus Evaluation Report" in report
        assert "Precision" in report
        assert "Recall" in report
        assert "F1 Score" in report


class TestEvaluationHarness:
    """Tests for EvaluationHarness execution."""

    def test_vulnerability_matching(self):
        """_is_matching_vulnerability matches within tolerance window."""
        gt = GroundTruthVulnerability("CWE-89", "app/db.py", 20, 25, True)

        # Exact match
        assert _is_matching_vulnerability("app/db.py", 20, gt) is True
        # Within tolerance window (±5 lines)
        assert _is_matching_vulnerability("app/db.py", 22, gt) is True
        # Outside line tolerance window
        assert _is_matching_vulnerability("app/db.py", 35, gt) is False
        # Wrong file
        assert _is_matching_vulnerability("app/views.py", 20, gt) is False

    def test_run_evaluation_synthetic(self):
        """Harness executes successfully over sample benchmark."""
        dataset = create_sample_benchmark()
        harness = EvaluationHarness(dataset, provider_name="mock")
        metrics = harness.run_evaluation(run_verifications=True, run_fixes=True)

        assert metrics.total_expected_vulnerabilities > 0
        assert metrics.precision >= 0.0
        assert metrics.recall >= 0.0
        assert metrics.total_pipeline_time_seconds >= 0.0
