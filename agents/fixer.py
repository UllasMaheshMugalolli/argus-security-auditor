"""Fix pipeline orchestrator for Phase 4.

Generates patches for high-plausibility findings, applies them via Git,
optionally pushes to GitHub and opens PRs.
"""

from __future__ import annotations

import os
import subprocess
import sys
from dataclasses import dataclass
from typing import Optional

_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

from agents.context_extractor import extract_context
from agents.fix_generator import generate_fix
from agents.github_app import get_auth_token
from agents.git_ops import (
    apply_fix_to_file,
    build_commit_message,
    build_pr_body,
    checkout_branch,
    create_fix_branch,
    delete_local_branch,
    get_current_branch,
    get_remote_url,
    is_git_repo,
    open_pull_request_with_retry,
    parse_github_repo,
    push_branch,
    reset_repository,
    stage_and_commit,
    verify_access_before_action,
)
from agents.models import AnalysisResult
from cli.db import (
    get_analysis_for_finding,
    get_connection,
    get_repo_settings,
    get_verification_for_finding,
    init_schema,
    insert_fix_patch,
    list_artifacts_for_scan,
    list_findings,
    update_finding_status,
)
from cli.models import Finding


@dataclass
class FixSummary:
    """Summary statistics for a fix generation run."""

    scan_id: int
    total_findings: int
    candidates: int
    fixes_applied: int
    fixes_pushed: int
    prs_opened: int
    errors: int
    provider: str


def fix_scan(
    scan_id: int,
    database_url: str,
    provider_name: str = "mock",
    repo_path: Optional[str] = None,
    min_score: float = 0.6,
    push: bool = False,
    run_tests: bool = False,
    github_token: Optional[str] = None,
) -> FixSummary:
    """Generate and apply fixes for findings in a scan.

    Parameters
    ----------
    scan_id:
        Scan ID whose findings to fix.
    database_url:
        Postgres connection string.
    provider_name:
        LLM provider for fix generation.
    repo_path:
        Path to the Git repository. Defaults to cwd.
    min_score:
        Minimum plausibility score to attempt a fix.
    push:
        If True, push fix branches to origin and open GitHub PRs.
    run_tests:
        If True, run ``pytest`` on patched code before committing.
    github_token:
        GitHub PAT for PR creation. Falls back to GITHUB_TOKEN env var.

    Returns
    -------
    FixSummary
    """
    conn = get_connection(database_url)
    init_schema(conn)

    base = repo_path or os.getcwd()

    # Get GitHub authentication token (App installation token or PAT fallback)
    if not github_token:
        try:
            github_token = get_auth_token()
        except ValueError:
            github_token = ""

    findings_rows = list_findings(conn, scan_id)

    if not findings_rows:
        conn.close()
        return FixSummary(
            scan_id=scan_id, total_findings=0, candidates=0,
            fixes_applied=0, fixes_pushed=0, prs_opened=0,
            errors=0, provider=provider_name,
        )

    git_available = is_git_repo(base)
    original_branch = get_current_branch(base) if git_available else "main"
    remote_url = get_remote_url(base) if git_available else ""
    gh_repo_info = parse_github_repo(remote_url) if remote_url else None

    # Pre-verify repo access if we are operating on GitHub
    if gh_repo_info and (push or github_token):
        owner, repo_name = gh_repo_info
        if not verify_access_before_action(owner, repo_name):
            print(f"  [ACCESS_REVOKED] Access to repository {owner}/{repo_name} has been revoked or expired.")
            conn.close()
            return FixSummary(
                scan_id=scan_id, total_findings=len(findings_rows), candidates=0,
                fixes_applied=0, fixes_pushed=0, prs_opened=0,
                errors=len(findings_rows), provider=provider_name,
            )

    candidates = 0
    applied = 0
    pushed = 0
    prs = 0
    errors = 0

    for row in findings_rows:
        finding_id = row["id"]

        # 1. Check analysis score
        analyses = get_analysis_for_finding(conn, finding_id)
        if analyses:
            latest = analyses[0]
            analysis = AnalysisResult(
                plausibility_score=latest.get("plausibility_score", 0.5),
                is_true_positive=latest.get("is_true_positive", True),
                explanation=latest.get("explanation", ""),
                suggested_fix=latest.get("suggested_fix", ""),
            )
        else:
            analysis = AnalysisResult(
                plausibility_score=0.85 if row.get("severity") == "ERROR" else 0.5,
                is_true_positive=True,
            )

        if analysis.plausibility_score < min_score:
            continue

        candidates += 1

        finding = Finding(
            check_id=row.get("check_id", "unknown"),
            path=row.get("file_path", ""),
            start_line=row.get("start_line", 0),
            end_line=row.get("end_line", 0),
            message=row.get("message", ""),
            severity=row.get("severity", "INFO"),
            snippet=row.get("snippet", ""),
        )

        file_path = finding.path
        if not os.path.isabs(file_path):
            file_path = os.path.join(base, file_path)

        # 2. Generate fix
        context = extract_context(file_path, finding.start_line)
        try:
            fix_spec = generate_fix(finding, context, analysis, provider_name=provider_name)
        except Exception as exc:
            print(f"  [FIX_ERROR] {finding.check_id} @ {finding.path}:{finding.start_line} — {exc}")
            errors += 1
            continue

        # 3. Git operations
        branch_name = f"argus/fix-{finding.check_id}-L{finding.start_line}".replace("/", "-").replace(" ", "-")
        commit_hash = ""
        pr_url = ""
        status = "FIX_GENERATED"

        if git_available:
            # Return to original branch and reset to clean state first
            reset_repository(base, original_branch)

            # Create fix branch
            if create_fix_branch(base, branch_name):
                # Apply the fix
                relative_path = os.path.relpath(file_path, base) if os.path.isabs(file_path) else finding.path
                patch_ok = apply_fix_to_file(base, relative_path, fix_spec.original_code, fix_spec.fixed_code)

                if patch_ok:
                    # Optional: run tests
                    if run_tests:
                        test_result = subprocess.run(
                            ["python", "-m", "pytest", "--tb=short", "-q"],
                            cwd=base, capture_output=True, text=True, timeout=60,
                        )
                        if test_result.returncode != 0:
                            status = "FIX_TESTS_FAILED"
                            # Revert and clean up
                            checkout_branch(base, original_branch)
                            delete_local_branch(base, branch_name)
                            insert_fix_patch(
                                conn, finding_id, provider_name,
                                fix_spec.original_code, fix_spec.fixed_code,
                                fix_spec.unified_diff, fix_spec.explanation,
                                status, branch_name, "", "",
                            )
                            update_finding_status(conn, finding_id, "fix_tests_failed")
                            print(f"  [FIX_TESTS_FAILED] {finding.check_id} @ {finding.path}:{finding.start_line}")
                            errors += 1
                            continue

                    # Commit
                    commit_msg = build_commit_message(
                        finding.check_id, finding.path, finding.start_line,
                        fix_spec.explanation, finding.severity,
                    )
                    commit_hash = stage_and_commit(base, relative_path, commit_msg) or ""
                    status = "FIX_APPLIED"
                    applied += 1

                    # Push + PR
                    if push and commit_hash:
                        push_ok, push_err = push_branch(base, branch_name, github_token=github_token)
                        if push_ok:
                            pushed += 1

                            if gh_repo_info and github_token:
                                owner, repo_name = gh_repo_info

                                # Get verification status
                                verifications = get_verification_for_finding(conn, finding_id)
                                verif_status = verifications[0].get("status", "NOT_VERIFIED") if verifications else "NOT_VERIFIED"

                                # Check for signed exploit log URL in artifacts
                                exploit_url = ""
                                try:
                                    artifacts = list_artifacts_for_scan(conn, scan_id)
                                    for art in artifacts:
                                        if art.get("finding_id") == finding_id and "exploit" in art.get("artifact_type", ""):
                                            from agents.storage import get_storage
                                            exploit_url = get_storage().generate_signed_url(art["storage_key"], expiry_seconds=3600)
                                            break
                                except Exception:
                                    pass

                                pr_body = build_pr_body(
                                    finding.check_id, finding.path, finding.start_line,
                                    finding.severity, finding.message,
                                    analysis.explanation, verif_status,
                                    fix_spec.unified_diff, fix_spec.explanation,
                                    exploit_log_url=exploit_url,
                                )
                                try:
                                    pr_result = open_pull_request_with_retry(
                                        github_token, owner, repo_name,
                                        branch_name, original_branch,
                                        f"[Argus] Fix: {finding.check_id} in {finding.path}",
                                        pr_body,
                                    )
                                    pr_url = pr_result.pr_url
                                    status = "PR_OPENED"
                                    update_finding_status(conn, finding_id, "fix_pr_opened")
                                    prs += 1
                                    print(f"  [PR_OPENED] {pr_url}")
                                except Exception as exc:
                                    status = "PR_FAILED"
                                    print(f"  [PR_ERROR] {exc}")
                        else:
                            status = "PUSH_FAILED"
                            print(f"  [GIT_PUSH_FAILED] {push_err}")
                else:
                    status = "FIX_PATCH_FAILED"
                    errors += 1

                # Return to original branch
                checkout_branch(base, original_branch)
            else:
                status = "FIX_BRANCH_FAILED"
                errors += 1

        # 4. Persist to DB
        insert_fix_patch(
            conn, finding_id, provider_name,
            fix_spec.original_code, fix_spec.fixed_code,
            fix_spec.unified_diff, fix_spec.explanation,
            status, branch_name, commit_hash, pr_url,
        )

        emoji = {"FIX_APPLIED": "FIX_APPLIED", "FIX_GENERATED": "FIX_GENERATED"}.get(status, status)
        print(f"  [{emoji}] {finding.check_id} @ {finding.path}:{finding.start_line}")

    conn.close()

    return FixSummary(
        scan_id=scan_id,
        total_findings=len(findings_rows),
        candidates=candidates,
        fixes_applied=applied,
        fixes_pushed=pushed,
        prs_opened=prs,
        errors=errors,
        provider=provider_name,
    )
