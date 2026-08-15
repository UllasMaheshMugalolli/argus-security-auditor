"""Unit tests for webhook HMAC verification, fingerprinting, and schemas."""

import hashlib
import hmac
import json

from backend.app.api.webhooks import verify_github_signature
from backend.app.repositories.finding_repository import calculate_fingerprint
from backend.app.schemas import LLMAnalysisVerdict, ScanStatusEnum, FindingTriageStatus
from cli.scanner import compute_finding_fingerprint, filter_findings_to_diff
from cli.models import Finding


# ---------------------------------------------------------------------------
# HMAC SHA-256 verification
# ---------------------------------------------------------------------------

class TestWebhookSignature:
    """Test constant-time HMAC SHA-256 verification."""

    def test_valid_signature(self):
        secret = "test_webhook_secret"
        body = b'{"action":"opened"}'
        expected = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
        sig_header = f"sha256={expected}"
        assert verify_github_signature(body, sig_header, secret) is True

    def test_invalid_signature(self):
        secret = "test_webhook_secret"
        body = b'{"action":"opened"}'
        assert verify_github_signature(body, "sha256=deadbeef", secret) is False

    def test_missing_signature(self):
        assert verify_github_signature(b"body", None, "secret") is False

    def test_malformed_header(self):
        assert verify_github_signature(b"body", "not-sha256-prefixed", "secret") is False

    def test_empty_secret_with_signature(self):
        # When secret is empty, we shouldn't be calling verify at all,
        # but if we do, the signature should still be checked
        body = b'{"test": true}'
        expected = hmac.new(b"", body, hashlib.sha256).hexdigest()
        assert verify_github_signature(body, f"sha256={expected}", "") is True


# ---------------------------------------------------------------------------
# Fingerprint calculation
# ---------------------------------------------------------------------------

class TestFingerprinting:
    """Test finding fingerprint calculation."""

    def test_deterministic(self):
        fp1 = calculate_fingerprint(1, "app.py", "rule-sqli", "query = f'{x}'", 10)
        fp2 = calculate_fingerprint(1, "app.py", "rule-sqli", "query = f'{x}'", 10)
        assert fp1 == fp2
        assert len(fp1) == 64  # SHA-256 hex digest

    def test_different_inputs(self):
        fp1 = calculate_fingerprint(1, "app.py", "rule-sqli", "query = f'{x}'", 10)
        fp2 = calculate_fingerprint(1, "app.py", "rule-sqli", "query = f'{x}'", 11)
        assert fp1 != fp2

    def test_scanner_fingerprint_matches_repo(self):
        fp_scanner = compute_finding_fingerprint(1, "app.py", "rule", "code", 5)
        fp_repo = calculate_fingerprint(1, "app.py", "rule", "code", 5)
        assert fp_scanner == fp_repo


# ---------------------------------------------------------------------------
# Diff-scoped filtering
# ---------------------------------------------------------------------------

class TestDiffFiltering:
    """Test PR diff-scoped finding filtering."""

    def test_filter_keeps_matching(self):
        findings = [
            Finding("rule-1", "app.py", 10, 12, "msg", "ERROR", "code"),
            Finding("rule-2", "utils.py", 5, 5, "msg", "WARNING", "code"),
        ]
        changed = {"app.py": {10, 11, 12}}
        result = filter_findings_to_diff(findings, changed)
        assert len(result) == 1
        assert result[0].check_id == "rule-1"

    def test_filter_returns_all_when_no_diff(self):
        findings = [
            Finding("rule-1", "app.py", 1, 1, "msg", "ERROR"),
        ]
        result = filter_findings_to_diff(findings, {})
        assert len(result) == 1

    def test_filter_removes_non_matching(self):
        findings = [
            Finding("rule-1", "app.py", 100, 105, "msg", "ERROR"),
        ]
        changed = {"app.py": {1, 2, 3}}
        result = filter_findings_to_diff(findings, changed)
        assert len(result) == 0


# ---------------------------------------------------------------------------
# Pydantic LLM schema validation
# ---------------------------------------------------------------------------

class TestLLMSchema:
    """Test Pydantic LLMAnalysisVerdict validation."""

    def test_valid_verdict(self):
        v = LLMAnalysisVerdict(
            plausibility_score=0.85,
            is_true_positive=True,
            explanation="This is a SQL injection.",
            suggested_fix="Use parameterized queries.",
        )
        assert v.plausibility_score == 0.85
        assert v.is_true_positive is True

    def test_score_clamping(self):
        v = LLMAnalysisVerdict(
            plausibility_score=1.5,
            is_true_positive=False,
        )
        assert v.plausibility_score == 1.0

    def test_negative_score_clamping(self):
        v = LLMAnalysisVerdict(
            plausibility_score=-0.5,
            is_true_positive=False,
        )
        assert v.plausibility_score == 0.0

    def test_string_score_coercion(self):
        v = LLMAnalysisVerdict(
            plausibility_score="0.7",
            is_true_positive=True,
        )
        assert v.plausibility_score == 0.7


# ---------------------------------------------------------------------------
# Enum validity
# ---------------------------------------------------------------------------

class TestEnums:
    """Test scan status and finding triage status enums."""

    def test_scan_status_values(self):
        assert ScanStatusEnum.queued == "queued"
        assert ScanStatusEnum.completed == "completed"
        assert ScanStatusEnum.partial == "partial"

    def test_finding_triage_values(self):
        assert FindingTriageStatus.open == "open"
        assert FindingTriageStatus.sandbox_confirmed == "sandbox_confirmed"
        assert FindingTriageStatus.wont_fix == "wont_fix"
