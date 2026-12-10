"""Owner: B. Per-process I/O (B2.2).

Call ProcSampler.sample() every 1 s. It walks
psutil.process_iter(["pid","create_time","name","exe","cmdline","username","io_counters"])
and returns one ProcRef per process that WROTE something since the previous
sample, with write_bytes = the delta.

Notes:
  * Processes are keyed by (pid, create_time), never by pid alone (contract C2).
  * On Linux we use io_counters().write_chars when present (bytes handed to
    write(), including page-cache writes). write_bytes only counts what reached
    the disk, which lags and is 0 on tmpfs. On Windows, write_bytes is used.
  * Reading other users' io_counters needs root (Linux) or admin (Windows).
    Processes we cannot read are skipped silently.
  * Attribution (B2.3): for the few biggest writers of each sample we also count
    their open files under the watched dirs (files_touched). It is best effort:
    a fast ransomware closes each file quickly, so this undercounts.
  * A process that starts and exits between two samples (< 1 s) is never seen
    by itself. On Linux its I/O is added to its parent when the parent reaps it,
    so it shows up as e.g. "bash" or "powershell". The slow, smb and intermittent
    modes of the simulator run long enough to be attributed correctly.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

import psutil

from common.schemas import ProcRef

ATTRS = ["pid", "create_time", "name", "exe", "cmdline", "username", "io_counters"]


def _written(io) -> int:
    if io is None:
        return 0
    return int(getattr(io, "write_chars", None) or io.write_bytes)


def _under(path: str, roots: list[str]) -> bool:
    p = os.path.normcase(os.path.abspath(path))
    return any(p == r or p.startswith(r + os.sep) for r in roots)


class ProcSampler:
    def __init__(self, watch_dirs: Optional[list[str]] = None, open_files_top: int = 5,
                 exclude_pids: Optional[set[int]] = None) -> None:
        self.roots = [os.path.normcase(str(Path(d).expanduser().resolve())) for d in (watch_dirs or [])]
        self.open_files_top = open_files_top
        self.exclude = exclude_pids if exclude_pids is not None else {os.getpid()}
        self._prev: dict[tuple[int, float], int] = {}

    def sample(self) -> list[ProcRef]:
        current: dict[tuple[int, float], int] = {}
        out: list[tuple[ProcRef, psutil.Process]] = []
        for proc in psutil.process_iter(ATTRS):
            info = proc.info
            if info.get("pid") in self.exclude or info.get("create_time") is None:
                continue
            key = (info["pid"], info["create_time"])
            total = _written(info.get("io_counters"))
            current[key] = total
            if key not in self._prev:  # first time we see it: no delta yet
                continue
            delta = total - self._prev[key]
            if delta <= 0:
                continue
            out.append((ProcRef(
                pid=info["pid"], create_time=info["create_time"], name=info.get("name") or "?",
                exe=info.get("exe") or None, cmdline=list(info.get("cmdline") or []),
                username=info.get("username"), write_bytes=delta, files_touched=0), proc))
        self._prev = current
        out.sort(key=lambda t: t[0].write_bytes, reverse=True)
        if self.roots:
            for ref, proc in out[: self.open_files_top]:
                ref.files_touched = self._open_files_under_roots(proc)
        return [ref for ref, _ in out]

    def _open_files_under_roots(self, proc: psutil.Process) -> int:
        try:
            return sum(1 for f in proc.open_files() if _under(f.path, self.roots))
        except (psutil.Error, OSError):
            return 0


_default: Optional[ProcSampler] = None


def sample() -> list[ProcRef]:
    """Module-level shortcut with a shared sampler (first call returns [])."""
    global _default
    if _default is None:
        _default = ProcSampler()
    return _default.sample()
