"""Unit tests for agents/poc_generator.py."""

from agents.models import AnalysisResult, CodeContext
from agents.poc_generator import PoCSpec, generate_poc
from cli.models import Finding


def test_generate_poc_mock():
    finding = Finding(
        check_id="python-sql-injection",
        path="app.py",
        start_line=10,
        end_line=15,
        message="SQL injection vulnerability",
        severity="ERROR",
        snippet="query = f'SELECT * FROM users WHERE id = {user_id}'",
    )
    context = CodeContext(file_path="app.py", target_line=10)
    analysis = AnalysisResult(plausibility_score=0.95, is_true_positive=True)

    poc = generate_poc(finding, context, analysis, provider_name="mock")

    assert isinstance(poc, PoCSpec)
    assert poc.language == "python"
    assert "print('VULNERABLE')" in poc.script_code
    assert poc.expected_indicator == "VULNERABLE"
    assert poc.timeout_seconds == 10
