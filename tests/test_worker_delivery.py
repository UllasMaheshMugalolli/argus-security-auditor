"""Tests for scan worker, delivery service, and test runner modules."""

from unittest.mock import patch, MagicMock

from agents.test_runner import detect_test_framework, TestRunnerResult
from backend.app.services.delivery_service import (
    build_scan_summary_comment,
    build_check_run_summary,
    build_check_annotations,
)


# ---------------------------------------------------------------------------
# Test Runner
# ---------------------------------------------------------------------------

class TestTestRunner:
    """Test the test framework detector."""

    def test_detect_pytest(self, tmp_path):
        (tmp_path / "pyproject.toml").write_text("[tool.pytest]\n")
        result = detect_test_framework(str(tmp_path))
        assert result is not None
        assert result["framework"] == "pytest"

    def test_detect_npm(self, tmp_path):
        (tmp_path / "package.json").write_text('{"name":"test"}')
        result = detect_test_framework(str(tmp_path))
        assert result is not None
        assert result["framework"] == "npm"

    def test_detect_cargo(self, tmp_path):
        (tmp_path / "Cargo.toml").write_text("[package]")
        result = detect_test_framework(str(tmp_path))
        assert result is not None
        assert result["framework"] == "cargo"

    def test_detect_go(self, tmp_path):
        (tmp_path / "go.mod").write_text("module test")
        result = detect_test_framework(str(tmp_path))
        assert result is not None
        assert result["framework"] == "gotest"

    def test_detect_none(self, tmp_path):
        result = detect_test_framework(str(tmp_path))
        assert result is None


# ---------------------------------------------------------------------------
# Delivery Service
# ---------------------------------------------------------------------------

class TestDeliveryService:
    """Test delivery service comment and annotation builders."""

    def test_build_scan_summary_clean(self):
        comment = build_scan_summary_comment(
            total_candidates=10,
            plausible_count=3,
            confirmed_count=0,
            inconclusive_count=1,
        )
        assert "Argus Security Scan" in comment
        assert "10" in comment
        assert "0 confirmed" in comment

    def test_build_scan_summary_with_confirmed(self):
        comment = build_scan_summary_comment(
            total_candidates=5,
            plausible_count=2,
            confirmed_count=2,
            inconclusive_count=0,
            confirmed_findings=[
                {"rule_id": "sqli-1", "file_path": "app.py", "start_line": 10},
            ],
        )
        assert "2 confirmed" in comment
        assert "sqli-1" in comment

    def test_build_check_run_summary(self):
        summary, conclusion = build_check_run_summary(10, 3, 1, 2)
        assert "10 candidates" in summary
        assert conclusion == "action_required"  # confirmed > 0

    def test_build_check_run_summary_clean(self):
        summary, conclusion = build_check_run_summary(10, 0, 0, 0)
        assert conclusion == "success"

    def test_build_annotations(self):
        findings = [
            {"file_path": "app.py", "start_line": 5, "end_line": 7,
             "severity": "ERROR", "message": "SQL injection", "check_id": "sqli"},
        ]
        annotations = build_check_annotations(findings)
        assert len(annotations) == 1
        assert annotations[0]["path"] == "app.py"
        assert annotations[0]["annotation_level"] == "failure"


# ---------------------------------------------------------------------------
# No host subprocess in sandbox
# ---------------------------------------------------------------------------

class TestNoHostExecution:
    """Verify sandbox runner has no host subprocess fallback."""

    def test_no_subprocess_fallback(self):
        """Ensure _run_in_subprocess function does not exist in sandbox/runner.py."""
        import sandbox.runner as runner
        assert not hasattr(runner, "_run_in_subprocess"), \
            "CRITICAL: _run_in_subprocess must not exist — host execution is forbidden"
