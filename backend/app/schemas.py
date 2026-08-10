"""Pydantic response / request schemas for the Argus API."""

from __future__ import annotations

import datetime
from typing import List, Optional

from pydantic import BaseModel


# ---------------------------------------------------------------------------
# Response models
# ---------------------------------------------------------------------------

class ScanResponse(BaseModel):
    id: int
    repo_path: str
    started_at: Optional[datetime.datetime] = None
    finished_at: Optional[datetime.datetime] = None
    total_findings: int = 0


class FindingResponse(BaseModel):
    id: int
    check_id: Optional[str] = None
    file_path: Optional[str] = None
    start_line: int = 0
    end_line: int = 0
    message: Optional[str] = None
    severity: Optional[str] = None
    snippet: Optional[str] = None


class HealthResponse(BaseModel):
    status: str


# ---------------------------------------------------------------------------
# Request models
# ---------------------------------------------------------------------------

class ScanCreateRequest(BaseModel):
    """Body for POST /scans — trigger a new scan."""
    repo_path: str
    rules_dir: Optional[str] = None


# ---------------------------------------------------------------------------
# List wrappers
# ---------------------------------------------------------------------------

class ScanListResponse(BaseModel):
    scans: List[ScanResponse]
    count: int


class FindingListResponse(BaseModel):
    findings: List[FindingResponse]
    count: int


# ---------------------------------------------------------------------------
# Phase 2: Analysis models
# ---------------------------------------------------------------------------

class AnalyzeRequest(BaseModel):
    """Body for POST /scans/{id}/analyze."""
    provider: str = "mock"


class TraceStepResponse(BaseModel):
    id: int
    step_number: int
    action: Optional[str] = None
    input_summary: Optional[str] = None
    output_summary: Optional[str] = None
    created_at: Optional[datetime.datetime] = None


class AnalysisResponse(BaseModel):
    id: int
    finding_id: int
    provider: Optional[str] = None
    model: Optional[str] = None
    plausibility_score: Optional[float] = None
    is_true_positive: Optional[bool] = None
    explanation: Optional[str] = None
    suggested_fix: Optional[str] = None
    analyzed_at: Optional[datetime.datetime] = None
    # Optional nested fields
    file_path: Optional[str] = None
    start_line: Optional[int] = None
    check_id: Optional[str] = None


class AnalysisListResponse(BaseModel):
    analyses: List[AnalysisResponse]
    count: int


class AnalysisSummaryResponse(BaseModel):
    scan_id: int
    total_findings: int
    total_analyzed: int
    true_positives: int
    false_positives: int
    avg_score: float
    provider: str


# ---------------------------------------------------------------------------
# Phase 3: Verification models
# ---------------------------------------------------------------------------

class VerifyRequest(BaseModel):
    """Body for POST /scans/{id}/verify."""
    provider: str = "mock"
    min_score: float = 0.6
    use_docker: bool = False


class VerificationResponse(BaseModel):
    id: int
    finding_id: int
    status: str
    poc_script: Optional[str] = None
    output_log: Optional[str] = None
    execution_time_ms: Optional[float] = None
    executed_at: Optional[datetime.datetime] = None
    file_path: Optional[str] = None
    start_line: Optional[int] = None
    check_id: Optional[str] = None


class VerificationListResponse(BaseModel):
    verifications: List[VerificationResponse]
    count: int


class VerificationSummaryResponse(BaseModel):
    scan_id: int
    total_findings: int
    candidates_verified: int
    confirmed_count: int
    failed_count: int
    error_count: int
    provider: str


# ---------------------------------------------------------------------------
# Phase 4: Fix models
# ---------------------------------------------------------------------------

class FixRequest(BaseModel):
    """Body for POST /scans/{id}/fix."""
    provider: str = "mock"
    min_score: float = 0.6
    push: bool = False
    run_tests: bool = False
    repo_path: Optional[str] = None


class FixResponse(BaseModel):
    id: int
    finding_id: int
    provider: str
    status: str
    unified_diff: Optional[str] = None
    explanation: Optional[str] = None
    branch_name: Optional[str] = None
    commit_hash: Optional[str] = None
    pr_url: Optional[str] = None
    created_at: Optional[datetime.datetime] = None
    file_path: Optional[str] = None
    start_line: Optional[int] = None
    check_id: Optional[str] = None


class FixListResponse(BaseModel):
    fixes: List[FixResponse]
    count: int


class FixSummaryResponse(BaseModel):
    scan_id: int
    total_findings: int
    candidates: int
    fixes_applied: int
    fixes_pushed: int
    prs_opened: int
    errors: int
    provider: str



