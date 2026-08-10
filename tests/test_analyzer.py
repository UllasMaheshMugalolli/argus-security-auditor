"""Integration test for the analysis pipeline using mock provider.

Requires tree-sitter to be installed but NOT a database (tests the
analyzer logic with mocked DB interactions).
"""

import os
import tempfile
import unittest

from agents.analyzer import analyze_single_finding
from agents.models import AnalysisResult
from cli.models import Finding


_SAMPLE_CODE = '''\
import os

def unsafe_exec(user_input):
    """Execute arbitrary user code — dangerous!"""
    exec(user_input)

def main():
    data = input("Enter code: ")
    unsafe_exec(data)
'''


class TestAnalyzeSingleFinding(unittest.TestCase):
    """Test one-off finding analysis (no DB needed)."""

    def setUp(self):
        self.tmpfile = tempfile.NamedTemporaryFile(
            mode="w", suffix=".py", delete=False
        )
        self.tmpfile.write(_SAMPLE_CODE)
        self.tmpfile.close()
        self.path = self.tmpfile.name

    def tearDown(self):
        os.unlink(self.path)

    def test_analyze_returns_result(self):
        finding = Finding(
            check_id="python-exec-usage",
            path=self.path,
            start_line=5,
            end_line=5,
            message="Avoid use of exec()",
            severity="ERROR",
            snippet="exec(user_input)",
        )

        result = analyze_single_finding(
            finding=finding,
            file_path=self.path,
            provider_name="mock",
        )

        self.assertIsInstance(result, AnalysisResult)
        self.assertEqual(result.provider, "mock")
        self.assertGreater(result.plausibility_score, 0.0)
        self.assertLessEqual(result.plausibility_score, 1.0)
        self.assertIn("python-exec-usage", result.explanation)

    def test_analyze_with_nonexistent_file(self):
        finding = Finding(
            check_id="test-rule",
            path="/nonexistent/file.py",
            start_line=1,
            end_line=1,
            message="Test",
            severity="INFO",
            snippet="pass",
        )

        # Should not crash — context extractor handles missing files
        result = analyze_single_finding(
            finding=finding,
            file_path="/nonexistent/file.py",
            provider_name="mock",
        )
        self.assertIsInstance(result, AnalysisResult)

    def test_result_has_trace(self):
        finding = Finding(
            check_id="test-rule",
            path=self.path,
            start_line=5,
            end_line=5,
            message="Test",
            severity="WARNING",
            snippet="exec(x)",
        )

        result = analyze_single_finding(
            finding=finding,
            file_path=self.path,
            provider_name="mock",
        )

        self.assertGreaterEqual(len(result.trace), 2)


if __name__ == "__main__":
    unittest.main()
