from __future__ import annotations

import asyncio
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

# Do NOT .resolve() sys.executable — venv/bin/python is a symlink to the system interpreter!
VENV_BIN = Path(sys.executable).parent


@dataclass
class SubprocessResult:
    returncode: int
    stdout: str
    stderr: str
    timed_out: bool = False


def resolve_binary(name: str) -> Optional[str]:
    """Locate an open-source CLI tool inside the active venv first, then system PATH."""
    for suffix in ("", ".exe", ".cmd", ".bat"):
        candidate = VENV_BIN / f"{name}{suffix}"
        if candidate.exists() and candidate.is_file():
            return str(candidate)
    return shutil.which(name)


async def run_safe_exec(
    binary: str,
    args: list[str],
    *,
    timeout_s: float = 20.0,
    max_output_bytes: int = 200_000,
    stdin_bytes: bytes | None = None,
    cwd: str | None = None,
) -> SubprocessResult:
    """Execute a CLI binary safely without a shell (never shell=True)."""
    proc = await asyncio.create_subprocess_exec(
        binary,
        *args,
        stdin=asyncio.subprocess.PIPE if stdin_bytes is not None else asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        cwd=cwd,
    )
    try:
        stdout_b, stderr_b = await asyncio.wait_for(
            proc.communicate(input=stdin_bytes), timeout=timeout_s
        )
    except asyncio.TimeoutError:
        try:
            proc.kill()
            await proc.communicate()
        except Exception:
            pass
        return SubprocessResult(returncode=-1, stdout="", stderr="", timed_out=True)

    return SubprocessResult(
        returncode=proc.returncode or 0,
        stdout=stdout_b[:max_output_bytes].decode("utf-8", errors="replace"),
        stderr=stderr_b[:max_output_bytes].decode("utf-8", errors="replace"),
        timed_out=False,
    )
