"""Runs a validated action: fixed argv, clean env, timeout, captured and scrubbed output (spec §5.3)."""

from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
from dataclasses import dataclass

from .actions import READ, Action

SAFE_PATH = "/usr/sbin:/usr/bin:/sbin:/bin"
SAFE_ENV = {
    "PATH": SAFE_PATH,
    "LANG": "C.UTF-8",
    "LC_ALL": "C.UTF-8",
    "DEBIAN_FRONTEND": "noninteractive",
    "SYSTEMD_PAGER": "",
    "SYSTEMD_COLORS": "0",
    "NO_COLOR": "1",
}
MAX_OUTPUT = 32 * 1024
_DATA_PATH = re.compile(r"/(home|root|media|mnt|run/media|run/user)/[^\s'\"]+")


def scrub(text: str) -> str:
    """Replace the whole path below a data root (user names, file and volume names)."""
    return _DATA_PATH.sub(lambda m: f"/{m.group(1)}/<redacted>", text)


@dataclass
class StepResult:
    exit: int | None  # None: tool not installed
    output: str


@dataclass
class ExecResult:
    exit: int
    output: str


class Runner:
    def run(self, argv: tuple[str, ...], timeout: int) -> StepResult:
        exe = shutil.which(argv[0], path=SAFE_PATH)
        if exe is None:
            return StepResult(None, f"{argv[0]}: not installed")
        proc = subprocess.Popen([exe, *argv[1:]], stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                env=SAFE_ENV, cwd="/", start_new_session=True)
        try:
            out, _ = proc.communicate(timeout=timeout)
            code = proc.returncode
        except subprocess.TimeoutExpired:
            os.killpg(proc.pid, signal.SIGKILL)
            out, _ = proc.communicate()
            out += b"\n[timeout]"
            code = 124
        return StepResult(code, out.decode("utf-8", "replace"))


def execute(action: Action, args: dict, tier: str, runner: Runner) -> ExecResult:
    """Read actions run every step; change actions stop at the first failure."""
    if action.run:
        return ExecResult(0, action.run(args))
    parts, exit_code = [], 0
    for step in action.build(args):
        r = runner.run(step.argv, action.timeout)
        if r.exit is None and step.optional:
            parts.append(f"[{step.argv[0]} not installed, skipped]")
            continue
        code = 127 if r.exit is None else r.exit
        parts.append(f"$ {' '.join(step.argv)}\n{r.output}".rstrip())
        if code != 0:
            exit_code = code
            if tier != READ:
                break
    text = "\n".join(parts)
    if action.post:
        text = action.post(text)
    text = scrub(text)
    if len(text) > MAX_OUTPUT:
        text = "[truncated]\n" + text[-MAX_OUTPUT:]
    return ExecResult(exit_code, text)
