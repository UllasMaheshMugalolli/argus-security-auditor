"""Tests for ModelProvider abstraction and mock provider."""

import unittest

from agents.factory import get_provider
from agents.mock_provider import MockProvider
from agents.models import AnalysisResult, CodeContext
from agents.provider import ModelProvider
from cli.models import Finding


def _make_finding(**kwargs) -> Finding:
    defaults = {
        "check_id": "python-exec-usage",
        "path": "app.py",
        "start_line": 10,
        "end_line": 10,
        "message": "Avoid use of exec()",
        "severity": "ERROR",
        "snippet": "exec(user_input)",
    }
    defaults.update(kwargs)
    return Finding(**defaults)


def _make_context(**kwargs) -> CodeContext:
    defaults = {
        "file_path": "app.py",
        "target_line": 10,
        "function_name": "run_code",
        "function_body": "def run_code(user_input):\n    exec(user_input)",
    }
    defaults.update(kwargs)
    return CodeContext(**defaults)


class TestMockProvider(unittest.TestCase):
    """Tests for the mock LLM provider."""

    def test_implements_abc(self):
        provider = MockProvider()
        self.assertIsInstance(provider, ModelProvider)

    def test_returns_analysis_result(self):
        provider = MockProvider()
        finding = _make_finding()
        context = _make_context()

        result = provider.analyze_finding(finding, context)

        self.assertIsInstance(result, AnalysisResult)
        self.assertEqual(result.provider, "mock")
        self.assertEqual(result.model, "mock-v1")

    def test_severity_based_scoring(self):
        provider = MockProvider()
        context = _make_context()

        # ERROR → 0.85
        error_finding = _make_finding(severity="ERROR")
        r1 = provider.analyze_finding(error_finding, context)
        self.assertAlmostEqual(r1.plausibility_score, 0.85, places=2)

        # WARNING → 0.60
        warn_finding = _make_finding(severity="WARNING")
        r2 = provider.analyze_finding(warn_finding, context)
        self.assertAlmostEqual(r2.plausibility_score, 0.60, places=2)

        # INFO → 0.30
        info_finding = _make_finding(severity="INFO")
        r3 = provider.analyze_finding(info_finding, context)
        self.assertAlmostEqual(r3.plausibility_score, 0.30, places=2)

    def test_custom_score_override(self):
        provider = MockProvider(default_score=0.99, default_is_tp=True)
        result = provider.analyze_finding(_make_finding(), _make_context())
        self.assertAlmostEqual(result.plausibility_score, 0.99)
        self.assertTrue(result.is_true_positive)

    def test_trace_steps_populated(self):
        provider = MockProvider()
        result = provider.analyze_finding(_make_finding(), _make_context())
        self.assertGreaterEqual(len(result.trace), 2)
        actions = [s.action for s in result.trace]
        self.assertIn("extract_context", actions)
        self.assertIn("build_prompt", actions)

    def test_explanation_contains_finding_id(self):
        provider = MockProvider()
        result = provider.analyze_finding(_make_finding(), _make_context())
        self.assertIn("python-exec-usage", result.explanation)


class TestPromptBuilder(unittest.TestCase):
    """Test the shared prompt building logic."""

    def test_prompt_includes_finding_details(self):
        provider = MockProvider()
        finding = _make_finding()
        context = _make_context()

        prompt = provider.build_prompt(finding, context)

        self.assertIn("python-exec-usage", prompt)
        self.assertIn("ERROR", prompt)
        self.assertIn("exec(user_input)", prompt)
        self.assertIn("plausibility_score", prompt)

    def test_prompt_includes_context(self):
        provider = MockProvider()
        finding = _make_finding()
        context = _make_context(
            function_name="run_code",
            function_body="def run_code(x):\n    exec(x)",
        )

        prompt = provider.build_prompt(finding, context)
        self.assertIn("run_code", prompt)


class TestResponseParser(unittest.TestCase):
    """Test the shared response parsing logic."""

    def test_parses_valid_json(self):
        provider = MockProvider()
        raw = '{"plausibility_score": 0.9, "is_true_positive": true, "explanation": "Real bug", "suggested_fix": "Use ast.literal_eval"}'
        result = provider.parse_response(raw)
        self.assertAlmostEqual(result["plausibility_score"], 0.9)
        self.assertTrue(result["is_true_positive"])

    def test_parses_json_in_code_fences(self):
        provider = MockProvider()
        raw = '```json\n{"plausibility_score": 0.5, "is_true_positive": false, "explanation": "FP", "suggested_fix": ""}\n```'
        result = provider.parse_response(raw)
        self.assertAlmostEqual(result["plausibility_score"], 0.5)

    def test_handles_garbage_response(self):
        provider = MockProvider()
        raw = "I don't understand the question"
        result = provider.parse_response(raw)
        # Should return conservative defaults
        self.assertAlmostEqual(result["plausibility_score"], 0.5)
        self.assertTrue(result["is_true_positive"])

    def test_clamps_score_to_valid_range(self):
        provider = MockProvider()
        raw = '{"plausibility_score": 5.0, "is_true_positive": true, "explanation": "x", "suggested_fix": ""}'
        result = provider.parse_response(raw)
        self.assertLessEqual(result["plausibility_score"], 1.0)


class TestFactory(unittest.TestCase):
    """Test the provider factory."""

    def test_creates_mock_provider(self):
        provider = get_provider("mock")
        self.assertIsInstance(provider, MockProvider)

    def test_default_is_mock(self):
        import os
        # Temporarily unset MODEL_PROVIDER
        old = os.environ.pop("MODEL_PROVIDER", None)
        try:
            provider = get_provider()
            self.assertIsInstance(provider, MockProvider)
        finally:
            if old is not None:
                os.environ["MODEL_PROVIDER"] = old

    def test_unknown_provider_raises(self):
        with self.assertRaises(ValueError):
            get_provider("nonexistent_provider")

    def test_groq_requires_api_key(self):
        import os
        old = os.environ.pop("GROQ_API_KEY", None)
        try:
            with self.assertRaises(ValueError):
                get_provider("groq")
        finally:
            if old is not None:
                os.environ["GROQ_API_KEY"] = old

    def test_gemini_requires_api_key(self):
        import os
        old = os.environ.pop("GEMINI_API_KEY", None)
        try:
            with self.assertRaises(ValueError):
                get_provider("gemini")
        finally:
            if old is not None:
                os.environ["GEMINI_API_KEY"] = old


if __name__ == "__main__":
    unittest.main()
