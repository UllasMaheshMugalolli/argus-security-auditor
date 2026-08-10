"""Integration test for agents/verifier.py."""

from unittest.mock import MagicMock, patch

from agents.verifier import verify_scan, VerificationSummary


@patch("agents.verifier.get_connection")
@patch("agents.verifier.init_schema")
@patch("agents.verifier.list_findings")
@patch("agents.verifier.get_analysis_for_finding")
@patch("agents.verifier.insert_verification_result")
def test_verify_scan_mock(
    mock_insert_verif,
    mock_get_analysis,
    mock_list_findings,
    mock_init_schema,
    mock_get_conn,
):
    mock_conn = MagicMock()
    mock_get_conn.return_value = mock_conn

    # 2 mock findings
    mock_list_findings.return_value = [
        {
            "id": 1,
            "check_id": "rule-1",
            "file_path": "app.py",
            "start_line": 5,
            "end_line": 5,
            "message": "Potential SQLi",
            "severity": "ERROR",
            "snippet": "query = f'SELECT {id}'",
        },
        {
            "id": 2,
            "check_id": "rule-2",
            "file_path": "utils.py",
            "start_line": 10,
            "end_line": 10,
            "message": "Low risk finding",
            "severity": "INFO",
            "snippet": "print(x)",
        },
    ]

    # Finding 1 has high score (0.9), Finding 2 has low score (0.2)
    mock_get_analysis.side_effect = [
        [{"plausibility_score": 0.9, "is_true_positive": True, "explanation": "High risk"}],
        [{"plausibility_score": 0.2, "is_true_positive": False, "explanation": "Low risk"}],
    ]

    mock_insert_verif.return_value = 101

    summary = verify_scan(
        scan_id=1,
        database_url="postgresql://mock:mock@localhost:5432/mock",
        provider_name="mock",
        min_score=0.6,
        use_docker=False,
    )

    assert isinstance(summary, VerificationSummary)
    assert summary.scan_id == 1
    assert summary.total_findings == 2
    assert summary.candidates_verified == 1
    assert summary.confirmed_count == 1
    assert summary.failed_count == 0
    assert summary.error_count == 0
