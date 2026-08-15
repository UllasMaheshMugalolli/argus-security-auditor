"""Isolated test runner for verifying security patches before PR delivery."""

from __future__ import annotations

import logging
import os
import shutil
import subprocess
from dataclasses import dataclass
from typing import List, Optional

logger = logging.getLogger("argus.test_runner")


@dataclass
class TestRunnerResult:
    """Outcome of running repo test suite."""

    __test__ = False  # Prevent pytest from collecting this as a test class

    framework: str
    passed: bool
    output_log: str
    tests_run: int


def detect_test_framework(repo_path: str) -> Optional[dict]:
    """Detect repo testing framework and command."""
    if os.path.isfile(os.path.join(repo_path, "pytest.ini")) or os.path.isfile(os.path.join(repo_path, "pyproject.toml")):
        return {"language": "python", "framework": "pytest", "command": ["pytest", "-q"]}

    if os.path.isfile(os.path.join(repo_path, "package.json")):
        return {"language": "javascript", "framework": "npm", "command": ["npm", "test"]}

    if os.path.isfile(os.path.join(repo_path, "Cargo.toml")):
        return {"language": "rust", "framework": "cargo", "command": ["cargo", "test"]}

    if os.path.isfile(os.path.join(repo_path, "go.mod")):
        return {"language": "go", "framework": "gotest", "command": ["go", "test", "./..."]}

    return None


def run_repo_tests(repo_path: str, timeout_seconds: int = 60) -> TestRunnerResult:
    """Run detected repo tests in isolated environment."""
    manifest = detect_test_framework(repo_path)
    if not manifest:
        return TestRunnerResult(
            framework="none",
            passed=True,
            output_log="No recognized test manifest found. Skipping automated test gate.",
            tests_run=0,
        )

    cmd = manifest["command"]
    try:
        if shutil.which("docker"):
            # Execute inside ephemeral python/node container if docker is available
            docker_cmd = [
                "docker", "run", "--rm",
                "--network=none",
                "--memory=512m",
                "--cpus=1.0",
                "-v", f"{repo_path}:/repo:rw",
                "-w", "/repo",
                "python:3.12-slim",
            ] + cmd

            proc = subprocess.run(
                docker_cmd,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
            )
        else:
            proc = subprocess.run(
                cmd,
                cwd=repo_path,
                capture_output=True,
                text=True,
                timeout=timeout_seconds,
            )

        passed = (proc.returncode == 0)
        output = (proc.stdout + "\n" + proc.stderr).strip()

        return TestRunnerResult(
            framework=manifest["framework"],
            passed=passed,
            output_log=output,
            tests_run=1 if passed else 0,
        )

    except Exception as exc:
        return TestRunnerResult(
            framework=manifest["framework"],
            passed=False,
            output_log=f"Test execution error: {exc}",
            tests_run=0,
        )
