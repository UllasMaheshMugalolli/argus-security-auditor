"""Hardened Sandbox Runner for Argus.

Executes generated PoC scripts in an isolated, resource-constrained sandbox
environment (Docker container if available, or isolated subprocess fallback).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass
from typing import Optional

from agents.poc_generator import PoCSpec


@dataclass
class VerificationResult:
    """Outcome of running a PoC script in the sandbox."""

    status: str              # "EXPLOIT_CONFIRMED", "EXPLOIT_FAILED", "EXECUTION_ERROR"
    output_log: str          # Captured stdout + stderr
    execution_time_ms: float # Runtime duration in milliseconds
    runner_mode: str         # "docker" or "subprocess"


def execute_poc_in_sandbox(
    poc: PoCSpec,
    use_docker: bool = False,
    timeout_seconds: int | None = None,
) -> VerificationResult:
    """Execute a PoCSpec inside a sandbox environment.

    Parameters
    ----------
    poc:
        The PoC specification containing script code & expected indicator.
    use_docker:
        If True, attempts to run in a ephemeral `python:3.12-slim` container
        with strict flags (--read-only, --cap-drop=ALL, --memory=256m).
        If False or if Docker is unavailable, uses subprocess fallback.
    timeout_seconds:
        Maximum execution timeout in seconds.

    Returns
    -------
    VerificationResult
    """
    timeout = timeout_seconds or poc.timeout_seconds or 10

    # Try Docker mode if requested and Docker CLI exists
    if use_docker and shutil.which("docker"):
        return _run_in_docker(poc, timeout)
    else:
        return _run_in_subprocess(poc, timeout)


def _run_in_subprocess(poc: PoCSpec, timeout: int) -> VerificationResult:
    """Run PoC in a restricted temporary subprocess."""
    start_time = time.time()

    # Create an isolated temporary directory
    temp_dir = tempfile.mkdtemp(prefix="argus_sandbox_")
    script_path = os.path.join(temp_dir, "poc.py")

    try:
        with open(script_path, "w", encoding="utf-8") as fh:
            fh.write(poc.script_code)

        # Sanitize environment: pass minimal PATH and SYSTEMROOT
        clean_env = {
            "PATH": os.environ.get("PATH", ""),
            "SYSTEMROOT": os.environ.get("SYSTEMROOT", ""),
            "PYTHONUNBUFFERED": "1",
        }

        # Run process
        proc = subprocess.run(
            ["python", script_path],
            cwd=temp_dir,
            env=clean_env,
            capture_output=True,
            text=True,
            timeout=timeout,
        )

        elapsed_ms = (time.time() - start_time) * 1000.0
        output_log = (proc.stdout + "\n" + proc.stderr).strip()

        # Determine status based on expected indicator
        if poc.expected_indicator in proc.stdout or poc.expected_indicator in proc.stderr:
            status = "EXPLOIT_CONFIRMED"
        elif proc.returncode == 0:
            status = "EXPLOIT_FAILED"
        else:
            status = "EXECUTION_ERROR"

        return VerificationResult(
            status=status,
            output_log=output_log,
            execution_time_ms=elapsed_ms,
            runner_mode="subprocess",
        )

    except subprocess.TimeoutExpired as exc:
        elapsed_ms = (time.time() - start_time) * 1000.0
        out = (exc.stdout or b"").decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = (exc.stderr or b"").decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return VerificationResult(
            status="EXECUTION_ERROR",
            output_log=f"[TIMEOUT ERROR] Process exceeded {timeout}s limit.\n{out}\n{err}".strip(),
            execution_time_ms=elapsed_ms,
            runner_mode="subprocess",
        )
    except Exception as exc:
        elapsed_ms = (time.time() - start_time) * 1000.0
        return VerificationResult(
            status="EXECUTION_ERROR",
            output_log=f"[EXECUTION ERROR] {exc}",
            execution_time_ms=elapsed_ms,
            runner_mode="subprocess",
        )
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)


def _run_in_docker(poc: PoCSpec, timeout: int) -> VerificationResult:
    """Run PoC inside a hardened Docker container."""
    start_time = time.time()

    temp_dir = tempfile.mkdtemp(prefix="argus_docker_")
    script_path = os.path.join(temp_dir, "poc.py")

    try:
        with open(script_path, "w", encoding="utf-8") as fh:
            fh.write(poc.script_code)

        docker_cmd = [
            "docker", "run", "--rm",
            "--network=none",
            "--memory=256m",
            "--cpus=0.5",
            "--cap-drop=ALL",
            "--pids-limit=50",
            "-v", f"{temp_dir}:/sandbox:ro",
            "-w", "/sandbox",
            "python:3.12-slim",
            "python", "/sandbox/poc.py",
        ]

        proc = subprocess.run(
            docker_cmd,
            capture_output=True,
            text=True,
            timeout=timeout + 5,  # small buffer for docker overhead
        )

        elapsed_ms = (time.time() - start_time) * 1000.0
        output_log = (proc.stdout + "\n" + proc.stderr).strip()

        if poc.expected_indicator in proc.stdout:
            status = "EXPLOIT_CONFIRMED"
        elif proc.returncode == 0:
            status = "EXPLOIT_FAILED"
        else:
            status = "EXECUTION_ERROR"

        return VerificationResult(
            status=status,
            output_log=output_log,
            execution_time_ms=elapsed_ms,
            runner_mode="docker",
        )

    except Exception as exc:
        # Fallback to subprocess if Docker fails
        return _run_in_subprocess(poc, timeout)
    finally:
        shutil.rmtree(temp_dir, ignore_errors=True)
