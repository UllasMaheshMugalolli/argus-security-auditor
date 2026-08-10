import json
import subprocess
from pathlib import Path


def run_semgrep_local(repo: str):
    cmd = ["semgrep", "--config", "auto", "--json", "--quiet", repo]
    out = subprocess.check_output(cmd, stderr=subprocess.STDOUT)
    return out.decode("utf-8")


def parse_semgrep_json(semgrep_json: str):
    try:
        return json.loads(semgrep_json)
    except json.JSONDecodeError:
        start = semgrep_json.find("{")
        end = semgrep_json.rfind("}")
        if start == -1 or end == -1 or end <= start:
            raise ValueError("Failed to parse semgrep JSON output")
        try:
            return json.loads(semgrep_json[start : end + 1])
        except json.JSONDecodeError:
            raise ValueError("Failed to parse semgrep JSON output")


def validate_repo_path(repo: str):
    if repo == "/path/to/vulnerable-app":
        raise ValueError(
            "The path '/path/to/vulnerable-app' is a placeholder. "
            'Use a real local path, for example: python cli/argus_scan.py --repo "D:\\6th SEM\\Argus"'
        )

    if not Path(repo).exists():
        raise ValueError(
            f'Repo path not found: {repo}. Use an existing path, for example: "D:\\6th SEM\\Argus"'
        )

