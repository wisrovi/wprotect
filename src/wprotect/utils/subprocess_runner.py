"""Safe argument-list subprocess execution wrapper without shell invocation."""

import os
import subprocess
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class CommandResult:
    """Immutable outcome of a safely executed external command.

    Attributes:
        returncode (int): Process exit status code (`-1` when timed out).
        stdout (str): Captured standard output decoded as UTF-8.
        stderr (str): Captured standard error decoded as UTF-8.
        timed_out (bool): True when execution exceeded the configured timeout.
    """

    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


def run_safe_command(
    command: Sequence[str],
    cwd: Path | None = None,
    timeout: int = 120,
    env: Mapping[str, str] | None = None,
) -> CommandResult:
    """Execute an external command list with `shell=False` and bounded timeout.

    Args:
        command (Sequence[str]): Explicit argument vector (`argv`) without shell expansion.
        cwd (Path | None): Optional working directory for the child process.
        timeout (int): Maximum execution duration in seconds before termination.
        env (Mapping[str, str] | None): Optional environment overrides merged with `os.environ`.

    Returns:
        CommandResult: Captured exit code, stdout, stderr, and timeout flag.

    Raises:
        ValueError: If `command` is empty.
    """
    argv = [str(part) for part in command]
    if not argv:
        raise ValueError("Command argument list must not be empty.")

    merged_env = dict(os.environ)
    merged_env["PYTHONDONTWRITEBYTECODE"] = "1"
    if env is not None:
        merged_env.update(env)

    try:
        completed = subprocess.run(
            argv,
            cwd=str(cwd) if cwd is not None else None,
            env=merged_env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return CommandResult(
            returncode=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
            timed_out=False,
        )
    except subprocess.TimeoutExpired as exc:
        out_text = (
            exc.stdout.decode("utf-8", errors="replace")
            if isinstance(exc.stdout, bytes)
            else (exc.stdout or "")
        )
        err_text = (
            exc.stderr.decode("utf-8", errors="replace")
            if isinstance(exc.stderr, bytes)
            else (exc.stderr or "")
        )
        return CommandResult(
            returncode=-1,
            stdout=out_text,
            stderr=err_text,
            timed_out=True,
        )
