"""Unit tests for sandbox/runner.py."""

from agents.poc_generator import PoCSpec
from sandbox.runner import execute_poc_in_sandbox, VerificationResult


def test_sandbox_confirmed():
    poc = PoCSpec(
        script_code="import sys\nprint('VULNERABLE')\n",
        expected_indicator="VULNERABLE",
        timeout_seconds=5,
    )

    res = execute_poc_in_sandbox(poc, use_docker=False)

    assert isinstance(res, VerificationResult)
    assert res.status == "EXPLOIT_CONFIRMED"
    assert "VULNERABLE" in res.output_log
    assert res.execution_time_ms > 0


def test_sandbox_failed():
    poc = PoCSpec(
        script_code="import sys\nprint('SAFE')\n",
        expected_indicator="VULNERABLE",
        timeout_seconds=5,
    )

    res = execute_poc_in_sandbox(poc, use_docker=False)

    assert isinstance(res, VerificationResult)
    assert res.status == "EXPLOIT_FAILED"
    assert "SAFE" in res.output_log


def test_sandbox_timeout():
    poc = PoCSpec(
        script_code="import time\ntime.sleep(10)\n",
        expected_indicator="VULNERABLE",
        timeout_seconds=1,
    )

    res = execute_poc_in_sandbox(poc, use_docker=False)

    assert isinstance(res, VerificationResult)
    assert res.status == "EXECUTION_ERROR"
    assert "TIMEOUT ERROR" in res.output_log
