"""Owner: A. Process control shared by Linux and Windows (psutil works on both).

Not an owner-listed file: it only exists so actions_linux.py and actions_windows.py do not
duplicate the same code. Identity is re-verified right before every signal; on POSIX psutil
also refuses to signal a reused PID.
"""
from __future__ import annotations

import os
import time

import psutil

from common.schemas import ProcRef
from response.safety import ActionRefused, StaleTarget, live_process


def _wait_stopped(proc: psutil.Process, stopped: bool, seconds: float = 1.5) -> bool:
    """SIGSTOP/SIGCONT are delivered asynchronously: poll until the state really changed."""
    end = time.time() + seconds
    while time.time() < end:
        try:
            if (proc.status() == psutil.STATUS_STOPPED) == stopped:
                return True
        except psutil.NoSuchProcess:
            return False
        time.sleep(0.02)
    return False


def suspend(p: ProcRef) -> None:
    proc = live_process(p)
    try:
        proc.suspend()
        if os.name != "nt" and not _wait_stopped(proc, True):
            raise ActionRefused("suspend sent but the process is not stopped")
    except psutil.NoSuchProcess:
        raise StaleTarget("stale target: process not running") from None
    except psutil.AccessDenied:
        raise ActionRefused("access denied (run the agent as root/Administrator)") from None


def resume(p: ProcRef) -> None:
    proc = live_process(p)
    try:
        proc.resume()
        if os.name != "nt" and not _wait_stopped(proc, False):
            raise ActionRefused("resume sent but the process is still stopped")
    except psutil.NoSuchProcess:
        raise StaleTarget("stale target: process not running") from None
    except psutil.AccessDenied:
        raise ActionRefused("access denied (run the agent as root/Administrator)") from None


def kill(p: ProcRef, wait: float = 3.0) -> None:
    """SIGKILL / TerminateProcess. Works on a SIGSTOPped process. Verifies it is gone."""
    proc = live_process(p)
    try:
        proc.kill()
        proc.wait(timeout=wait)
    except psutil.NoSuchProcess:
        return
    except psutil.TimeoutExpired:
        if proc.is_running() and proc.status() != psutil.STATUS_ZOMBIE:
            raise ActionRefused("kill sent but the process is still running") from None
    except psutil.AccessDenied:
        raise ActionRefused("access denied (run the agent as root/Administrator)") from None