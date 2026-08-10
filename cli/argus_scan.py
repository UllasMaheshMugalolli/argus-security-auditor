#!/usr/bin/env python3
"""Argus CLI — static security scanner powered by Semgrep.

Usage examples
--------------
Scan a repository (results printed to stdout):
    python cli/argus_scan.py --repo "D:\\projects\\my-app"

Scan and persist to Postgres:
    $env:DATABASE_URL="postgresql://argus:argus@localhost:5432/argus"
    python cli/argus_scan.py --repo "D:\\projects\\my-app"

List stored scans:
    python cli/argus_scan.py --list-scans

List findings for a specific scan:
    python cli/argus_scan.py --list-findings --scan-id 1
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import sys
import textwrap

# ---------------------------------------------------------------------------
# Ensure the project root is on sys.path so ``cli.*`` imports work when
# this file is executed directly with ``python cli/argus_scan.py``.
# ---------------------------------------------------------------------------
_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _PROJECT_ROOT not in sys.path:
    sys.path.insert(0, _PROJECT_ROOT)

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

from cli.db import (
    get_connection,
    init_schema,
    insert_finding,
    insert_scan,
    list_analyses_for_scan,
    list_findings,
    list_fixes_for_scan,
    list_scans,
    list_verifications_for_scan,
    normalize_database_url,
    upsert_repository,
    upsert_rule,
)
from cli.models import ScanResult
from cli.scanner import normalize_findings, parse_semgrep_json, run_semgrep


# ---------------------------------------------------------------------------
# CLI helpers
# ---------------------------------------------------------------------------

def _print_table(rows: list[dict], columns: list[str]) -> None:
    """Pretty-print a list of dicts as an aligned table."""
    if not rows:
        print("  (no rows)")
        return

    # Determine column widths
    widths = {c: len(c) for c in columns}
    for row in rows:
        for c in columns:
            val = str(row.get(c, ""))
            widths[c] = max(widths[c], len(val))

    header = "  ".join(c.ljust(widths[c]) for c in columns)
    sep = "  ".join("-" * widths[c] for c in columns)
    print(header)
    print(sep)
    for row in rows:
        line = "  ".join(str(row.get(c, "")).ljust(widths[c]) for c in columns)
        print(line)


# ---------------------------------------------------------------------------
# Sub-commands
# ---------------------------------------------------------------------------

def cmd_scan(args: argparse.Namespace) -> None:
    """Run a Semgrep scan and optionally persist results."""
    repo_path = os.path.abspath(args.repo)
    print(f"[argus] Scanning: {repo_path}")

    started_at = datetime.datetime.now(datetime.timezone.utc)

    # 1. Run Semgrep
    try:
        raw = run_semgrep(repo_path, rules_dir=args.rules_dir)
    except (FileNotFoundError, RuntimeError) as exc:
        print(f"[argus] ERROR: {exc}", file=sys.stderr)
        sys.exit(1)

    # 2. Parse + normalize
    parsed = parse_semgrep_json(raw)
    findings = normalize_findings(parsed)

    scan = ScanResult(repo_path=repo_path, started_at=started_at, findings=findings)
    scan.finalize()

    print(f"[argus] Scan complete — {scan.total_findings} finding(s)")

    # 3. Print findings summary
    for f in findings:
        print(f"  [{f.severity}] {f.check_id} @ {f.path}:{f.start_line}")
        if f.message:
            for line in textwrap.wrap(f.message, width=78):
                print(f"         {line}")

    db_url = _get_db_url(args)
    if db_url:
        print(f"[argus] Persisting to database …")
        try:
            conn = get_connection(db_url)
            init_schema(conn)

            repo_id = upsert_repository(conn, repo_path)
            scan_id = insert_scan(
                conn, repo_id, scan.started_at, scan.finished_at, scan.total_findings
            )
            scan.scan_id = scan_id

            for f in findings:
                rule_db_id = upsert_rule(conn, f.check_id, f.severity)
                insert_finding(
                    conn,
                    scan_id=scan_id,
                    rule_db_id=rule_db_id,
                    file_path=f.path,
                    start_line=f.start_line,
                    end_line=f.end_line,
                    message=f.message,
                    severity=f.severity,
                    snippet=f.snippet,
                )

            conn.close()
            print(f"[argus] Saved scan id={scan_id} with {scan.total_findings} findings.")
        except Exception as exc:
            print(f"[argus] DB error: {exc}", file=sys.stderr)
    else:
        print("[argus] No DATABASE_URL set — skipping DB persistence.")


def _get_db_url(args: argparse.Namespace) -> str:
    """Resolve database URL from CLI args, env vars, or local default.

    Automatically handles host translation (@postgres -> @localhost) when
    running on the local machine outside of Docker.
    """
    db_url = args.database_url or os.environ.get("DATABASE_URL") or os.environ.get("DATABASE_URL_LOCAL")
    if not db_url:
        db_url = "postgresql://argus:argus@localhost:5432/argus"

    # If running outside docker and URL points to docker hostname 'postgres'
    if "@postgres:" in db_url:
        db_url = db_url.replace("@postgres:", "@localhost:")

    return normalize_database_url(db_url)


def cmd_list_scans(args: argparse.Namespace) -> None:
    """Print all stored scans."""
    db_url = _get_db_url(args)

    conn = get_connection(db_url)
    init_schema(conn)
    rows = list_scans(conn)
    conn.close()

    print(f"\n  Stored scans ({len(rows)}):\n")
    _print_table(rows, ["id", "repo_path", "started_at", "finished_at", "total_findings"])
    print()


def cmd_list_findings(args: argparse.Namespace) -> None:
    """Print findings for a given scan id."""
    db_url = _get_db_url(args)
    if args.scan_id is None:
        print("[argus] ERROR: --scan-id is required with --list-findings", file=sys.stderr)
        sys.exit(1)

    conn = get_connection(db_url)
    init_schema(conn)
    rows = list_findings(conn, args.scan_id)
    conn.close()

    print(f"\n  Findings for scan {args.scan_id} ({len(rows)}):\n")
    _print_table(
        rows,
        ["id", "check_id", "file_path", "start_line", "end_line", "severity", "message"],
    )
    print()


def cmd_analyze(args: argparse.Namespace) -> None:
    """Run LLM analysis on all findings for a scan."""
    db_url = _get_db_url(args)
    if args.scan_id is None:
        print("[argus] ERROR: --scan-id is required with --analyze", file=sys.stderr)
        sys.exit(1)

    provider_name = args.provider or os.environ.get("MODEL_PROVIDER", "mock")
    print(f"[argus] Analyzing scan {args.scan_id} with provider '{provider_name}' ...")

    from agents.analyzer import analyze_scan

    summary = analyze_scan(
        scan_id=args.scan_id,
        database_url=db_url,
        provider_name=provider_name,
    )

    print(f"\n[argus] Analysis complete:")
    print(f"  Provider        : {summary.provider}")
    print(f"  Total findings  : {summary.total_findings}")
    print(f"  Analyzed        : {summary.total_analyzed}")
    print(f"  True positives  : {summary.true_positives}")
    print(f"  False positives : {summary.false_positives}")
    print(f"  Avg score       : {summary.avg_score:.2f}")


def cmd_list_analyses(args: argparse.Namespace) -> None:
    """Print analysis results for a scan."""
    db_url = _get_db_url(args)
    if args.scan_id is None:
        print("[argus] ERROR: --scan-id is required with --list-analyses", file=sys.stderr)
        sys.exit(1)

    conn = get_connection(db_url)
    init_schema(conn)
    rows = list_analyses_for_scan(conn, args.scan_id)
    conn.close()

    print(f"\n  Analyses for scan {args.scan_id} ({len(rows)}):\n")
    _print_table(
        rows,
        ["id", "check_id", "file_path", "start_line", "provider",
         "plausibility_score", "is_true_positive", "explanation"],
    )
    print()


def cmd_verify(args: argparse.Namespace) -> None:
    """Run exploit verification on findings for a scan."""
    db_url = _get_db_url(args)
    if args.scan_id is None:
        print("[argus] ERROR: --scan-id is required with --verify", file=sys.stderr)
        sys.exit(1)

    provider_name = args.provider or os.environ.get("MODEL_PROVIDER", "mock")
    min_score = float(args.min_score or 0.6)

    print(f"[argus] Running exploit verification on scan {args.scan_id} (min score={min_score}) ...")

    from agents.verifier import verify_scan

    summary = verify_scan(
        scan_id=args.scan_id,
        database_url=db_url,
        provider_name=provider_name,
        min_score=min_score,
        use_docker=args.docker,
    )

    print(f"\n[argus] Verification complete:")
    print(f"  Provider            : {summary.provider}")
    print(f"  Total findings      : {summary.total_findings}")
    print(f"  Candidates verified : {summary.candidates_verified}")
    print(f"  EXPLOIT_CONFIRMED   : {summary.confirmed_count}")
    print(f"  EXPLOIT_FAILED      : {summary.failed_count}")
    print(f"  EXECUTION_ERROR     : {summary.error_count}")


def cmd_list_verifications(args: argparse.Namespace) -> None:
    """Print verification results for a scan."""
    db_url = _get_db_url(args)
    if args.scan_id is None:
        print("[argus] ERROR: --scan-id is required with --list-verifications", file=sys.stderr)
        sys.exit(1)

    conn = get_connection(db_url)
    init_schema(conn)
    rows = list_verifications_for_scan(conn, args.scan_id)
    conn.close()

    print(f"\n  Verifications for scan {args.scan_id} ({len(rows)}):\n")
    _print_table(
        rows,
        ["id", "check_id", "file_path", "start_line", "status", "execution_time_ms"],
    )
    print()


def cmd_fix(args: argparse.Namespace) -> None:
    """Generate and apply fixes for findings in a scan."""
    db_url = _get_db_url(args)
    if args.scan_id is None:
        print("[argus] ERROR: --scan-id is required with --fix", file=sys.stderr)
        sys.exit(1)

    provider_name = args.provider or os.environ.get("MODEL_PROVIDER", "mock")
    min_score = float(args.min_score or 0.6)
    repo_path = args.repo_path or os.getcwd()

    print(f"[argus] Generating fixes for scan {args.scan_id} (provider={provider_name}) ...")

    from agents.fixer import fix_scan

    summary = fix_scan(
        scan_id=args.scan_id,
        database_url=db_url,
        provider_name=provider_name,
        repo_path=repo_path,
        min_score=min_score,
        push=args.push,
        run_tests=args.run_tests,
    )

    print(f"\n[argus] Fix generation complete:")
    print(f"  Provider        : {summary.provider}")
    print(f"  Total findings  : {summary.total_findings}")
    print(f"  Candidates      : {summary.candidates}")
    print(f"  Fixes applied   : {summary.fixes_applied}")
    print(f"  Pushed          : {summary.fixes_pushed}")
    print(f"  PRs opened      : {summary.prs_opened}")
    print(f"  Errors          : {summary.errors}")


def cmd_list_fixes(args: argparse.Namespace) -> None:
    """Print fix patches for a scan."""
    db_url = _get_db_url(args)
    if args.scan_id is None:
        print("[argus] ERROR: --scan-id is required with --list-fixes", file=sys.stderr)
        sys.exit(1)

    conn = get_connection(db_url)
    init_schema(conn)
    rows = list_fixes_for_scan(conn, args.scan_id)
    conn.close()

    print(f"\n  Fixes for scan {args.scan_id} ({len(rows)}):\n")
    _print_table(
        rows,
        ["id", "check_id", "file_path", "start_line", "provider",
         "status", "branch_name", "pr_url"],
    )
    print()


# ---------------------------------------------------------------------------
# Argument parser
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="argus_scan",
        description="Argus — AI-assisted static security scanner",
    )

    parser.add_argument(
        "--repo",
        type=str,
        help="Path to repository to scan (e.g. D:\\\\projects\\\\my-app)",
    )
    parser.add_argument(
        "--rules-dir",
        type=str,
        default=None,
        help="Path to custom Semgrep rules directory",
    )
    parser.add_argument(
        "--database-url",
        type=str,
        default=None,
        help="Postgres connection URL (overrides DATABASE_URL env var)",
    )
    parser.add_argument(
        "--list-scans",
        action="store_true",
        help="List all stored scans from the database",
    )
    parser.add_argument(
        "--list-findings",
        action="store_true",
        help="List findings for a scan (requires --scan-id)",
    )
    parser.add_argument(
        "--scan-id",
        type=int,
        default=None,
        help="Scan ID to use with --list-findings / --analyze / --list-analyses",
    )

    # Phase 2: Analysis commands
    parser.add_argument(
        "--analyze",
        action="store_true",
        help="Run LLM analysis on findings (requires --scan-id)",
    )
    parser.add_argument(
        "--provider",
        type=str,
        default=None,
        help="LLM provider: groq, gemini, ollama, mock (default: mock)",
    )
    parser.add_argument(
        "--list-analyses",
        action="store_true",
        help="List analysis results for a scan (requires --scan-id)",
    )

    # Phase 3: Verification commands
    parser.add_argument(
        "--verify",
        action="store_true",
        help="Run exploit verification on findings (requires --scan-id)",
    )
    parser.add_argument(
        "--list-verifications",
        action="store_true",
        help="List verification results for a scan (requires --scan-id)",
    )
    parser.add_argument(
        "--min-score",
        type=float,
        default=0.6,
        help="Minimum LLM plausibility score threshold to trigger verification (default: 0.6)",
    )
    parser.add_argument(
        "--docker",
        action="store_true",
        help="Use Docker container sandbox instead of subprocess fallback",
    )

    # Phase 4: Fix commands
    parser.add_argument(
        "--fix",
        action="store_true",
        help="Generate and apply fixes for findings (requires --scan-id)",
    )
    parser.add_argument(
        "--list-fixes",
        action="store_true",
        help="List fix patches for a scan (requires --scan-id)",
    )
    parser.add_argument(
        "--push",
        action="store_true",
        help="Push fix branches to origin and open GitHub PRs",
    )
    parser.add_argument(
        "--run-tests",
        action="store_true",
        help="Run pytest on patched code before committing",
    )
    parser.add_argument(
        "--repo-path",
        type=str,
        default=None,
        help="Repository path for fix application (defaults to cwd)",
    )

    return parser


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    parser = build_parser()
    args = parser.parse_args()

    if args.list_scans:
        cmd_list_scans(args)
    elif args.list_findings:
        cmd_list_findings(args)
    elif args.analyze:
        cmd_analyze(args)
    elif args.list_analyses:
        cmd_list_analyses(args)
    elif args.verify:
        cmd_verify(args)
    elif args.list_verifications:
        cmd_list_verifications(args)
    elif args.fix:
        cmd_fix(args)
    elif args.list_fixes:
        cmd_list_fixes(args)
    elif args.repo:
        cmd_scan(args)
    else:
        parser.print_help()



if __name__ == "__main__":
    main()
