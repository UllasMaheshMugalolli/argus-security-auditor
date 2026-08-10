"""Semgrep execution and output parsing for Argus."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from typing import List, Optional

from cli.models import Finding

# Bundled Semgrep rules directory (ships with Argus)
_PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
_BUNDLED_RULES_DIR = os.path.join(_PROJECT_ROOT, "infra", "semgrep", "rules")


# ---------------------------------------------------------------------------
# Semgrep runner
# ---------------------------------------------------------------------------

def run_semgrep(
    repo_path: str,
    rules_dir: Optional[str] = None,
) -> str:
    """Run Semgrep against *repo_path* and return the raw JSON output.

    Parameters
    ----------
    repo_path:
        Absolute or relative path to the repository to scan.
    rules_dir:
        Optional path to a directory of custom Semgrep rules.
        Defaults to the bundled ``infra/semgrep/rules/`` directory
        shipped with Argus (fast, offline, no internet needed).

    Returns
    -------
    str
        Raw stdout from the ``semgrep`` invocation.

    Raises
    ------
    FileNotFoundError
        If *repo_path* does not exist.
    RuntimeError
        If ``semgrep`` is not installed or exits with a non-zero code that
        is not simply "findings found" (exit-code 1).
    """
    repo_path = os.path.abspath(repo_path)
    if not os.path.isdir(repo_path):
        raise FileNotFoundError(
            f"Repository path does not exist or is not a directory: {repo_path}\n"
            f"  Windows example: --repo \"D:\\projects\\my-app\"\n"
            f"  Linux example:   --repo /home/user/my-app"
        )

    # Resolve rules: explicit > bundled > p/default (internet)
    effective_rules = rules_dir
    if not effective_rules or not os.path.isdir(effective_rules):
        if os.path.isdir(_BUNDLED_RULES_DIR):
            effective_rules = _BUNDLED_RULES_DIR
        else:
            effective_rules = None

    cmd: list[str] = ["semgrep", "--json", "--quiet", "--metrics=off", "--disable-version-check"]
    if effective_rules:
        cmd.extend(["--config", effective_rules])
    else:
        cmd.extend(["--config", "p/default"])
    cmd.append(repo_path)

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=30,  # 30s timeout — local rules should finish in <5s
        )
    except FileNotFoundError:
        raise RuntimeError(
            "semgrep is not installed or not on PATH. "
            "Install with: pip install semgrep   or   brew install semgrep"
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError("Semgrep scan timed out after 30 seconds.")

    # Semgrep exits 0 on success (no findings) or 1 when findings exist.
    # Only treat exit codes >= 2 as real errors.
    if result.returncode >= 2:
        raise RuntimeError(
            f"semgrep exited with code {result.returncode}:\n{result.stderr}"
        )

    return result.stdout


# ---------------------------------------------------------------------------
# JSON parsing
# ---------------------------------------------------------------------------

def parse_semgrep_json(raw_output: str) -> dict:
    """Parse Semgrep JSON output, tolerating wrapper lines.

    Semgrep sometimes emits status lines before/after the JSON blob.  This
    function tries ``json.loads`` first; on failure it scans for the first
    ``{`` and last ``}`` to extract the JSON object.

    Returns
    -------
    dict
        Parsed JSON with at least a ``results`` key.

    Raises
    ------
    ValueError
        If no valid JSON object can be extracted.
    """
    raw = raw_output.strip()
    if not raw:
        return {"results": [], "errors": []}

    # Fast path: entire output is valid JSON
    try:
        data = json.loads(raw)
        if isinstance(data, dict):
            return data
    except json.JSONDecodeError:
        pass

    # Slow path: scan for embedded JSON object
    start = raw.find("{")
    end = raw.rfind("}")
    if start != -1 and end != -1 and end > start:
        try:
            data = json.loads(raw[start : end + 1])
            if isinstance(data, dict):
                return data
        except json.JSONDecodeError:
            pass

    raise ValueError(
        "Could not extract valid JSON from semgrep output. "
        f"First 200 chars: {raw[:200]}"
    )


# ---------------------------------------------------------------------------
# Finding normalization
# ---------------------------------------------------------------------------

def normalize_findings(parsed: dict) -> List[Finding]:
    """Convert parsed Semgrep JSON into a list of :class:`Finding` objects."""
    findings: List[Finding] = []
    for item in parsed.get("results", []):
        loc = item.get("start", {})
        end_loc = item.get("end", {})
        extra = item.get("extra", {})

        findings.append(
            Finding(
                check_id=item.get("check_id", "unknown"),
                path=item.get("path", ""),
                start_line=loc.get("line", 0),
                end_line=end_loc.get("line", 0),
                message=extra.get("message", item.get("extra", {}).get("message", "")),
                severity=extra.get("severity", "INFO"),
                snippet=extra.get("lines", ""),
                metadata=extra.get("metadata", {}),
            )
        )
    return findings
