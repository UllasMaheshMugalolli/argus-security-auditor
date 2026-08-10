"""Unit tests for agents/fix_generator.py."""

from agents.fix_generator import FixSpec, generate_fix, _compute_diff
from agents.models import AnalysisResult, CodeContext
from cli.models import Finding


class TestComputeDiff:
    def test_produces_unified_diff(self):
        original = "x = 1\ny = 2\n"
        fixed = "x = 1\ny = 3\n"
        diff = _compute_diff(original, fixed, "test.py")
        assert "--- a/test.py" in diff
        assert "+++ b/test.py" in diff
        assert "-y = 2" in diff
        assert "+y = 3" in diff

    def test_no_diff_when_identical(self):
        code = "x = 1\n"
        diff = _compute_diff(code, code, "test.py")
        assert diff == ""


class TestGenerateFixMock:
    def test_returns_fix_spec(self):
        finding = Finding(
            check_id="sql-injection",
            path="app.py",
            start_line=10,
            end_line=15,
            message="SQL injection",
            severity="ERROR",
            snippet="query = f'SELECT * FROM users WHERE id = {uid}'",
        )
        context = CodeContext(file_path="app.py", target_line=10)
        context.function_body = "def get_user(uid):\n    query = f'SELECT * FROM users WHERE id = {uid}'\n"
        analysis = AnalysisResult(plausibility_score=0.9, is_true_positive=True)

        fix = generate_fix(finding, context, analysis, provider_name="mock")

        assert isinstance(fix, FixSpec)
        assert fix.provider == "mock"
        assert fix.confidence > 0
        assert len(fix.unified_diff) > 0
        assert fix.original_code != ""
        assert fix.fixed_code != ""

    def test_mock_fix_has_explanation(self):
        finding = Finding(
            check_id="xss-vuln", path="view.py",
            start_line=5, end_line=5,
            message="XSS", severity="WARNING",
            snippet="return html",
        )
        context = CodeContext(file_path="view.py", target_line=5)
        analysis = AnalysisResult(plausibility_score=0.7, is_true_positive=True)

        fix = generate_fix(finding, context, analysis, provider_name="mock")

        assert "xss-vuln" in fix.explanation
