"""Integration test for agents/fixer.py."""

from unittest.mock import MagicMock, patch

from agents.fixer import fix_scan, FixSummary


@patch("agents.fixer.get_connection")
@patch("agents.fixer.init_schema")
@patch("agents.fixer.list_findings")
@patch("agents.fixer.get_analysis_for_finding")
@patch("agents.fixer.insert_fix_patch")
@patch("agents.fixer.is_git_repo", return_value=False)
def test_fix_scan_mock_no_git(
    mock_is_git,
    mock_insert_fix,
    mock_get_analysis,
    mock_list_findings,
    mock_init_schema,
    mock_get_conn,
):
    mock_conn = MagicMock()
    mock_get_conn.return_value = mock_conn

    mock_list_findings.return_value = [
        {
            "id": 1,
            "check_id": "sql-injection",
            "file_path": "app.py",
            "start_line": 5,
            "end_line": 5,
            "message": "SQL injection",
            "severity": "ERROR",
            "snippet": "query = f'SELECT {id}'",
        },
    ]

    mock_get_analysis.return_value = [
        {"plausibility_score": 0.9, "is_true_positive": True,
         "explanation": "High risk", "suggested_fix": "Use params"},
    ]

    mock_insert_fix.return_value = 201

    summary = fix_scan(
        scan_id=1,
        database_url="postgresql://mock:mock@localhost:5432/mock",
        provider_name="mock",
        min_score=0.6,
    )

    assert isinstance(summary, FixSummary)
    assert summary.scan_id == 1
    assert summary.total_findings == 1
    assert summary.candidates == 1
    # Without git, fixes are generated but status is FIX_GENERATED
    assert summary.errors == 0
    assert summary.provider == "mock"
