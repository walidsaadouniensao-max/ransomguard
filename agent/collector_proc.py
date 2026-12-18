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
import time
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
    """Cheap sampler: each call only reads (pid, create_time, io_counters) for all
    processes; name/exe/cmdline/username are fetched once per process, and only for
    processes that wrote something. That keeps one sample well under 0.5 s on
    Windows, so a ransomware that lives ~2 s is still seen several times."""

    def __init__(self, watch_dirs: Optional[list[str]] = None, open_files_top: int = 3,
                 exclude_pids: Optional[set[int]] = None) -> None:
        self.roots = [os.path.normcase(str(Path(d).expanduser().resolve())) for d in (watch_dirs or [])]
        self.open_files_top = open_files_top
        self.exclude = exclude_pids if exclude_pids is not None else {os.getpid()}
        self._prev: dict[tuple[int, float], int] = {}
        self._meta: dict[tuple[int, float], dict] = {}
        self._last: Optional[float] = None  # start time of the previous sample
        self.last_duration = 0.0

    def _metadata(self, key, proc: psutil.Process) -> dict:
        if key not in self._meta:
            try:
                self._meta[key] = proc.as_dict(["name", "exe", "cmdline", "username"])
            except (psutil.Error, OSError):
                self._meta[key] = {}
        return self._meta[key]

    def sample(self) -> list[ProcRef]:
        started = time.time()
        current: dict[tuple[int, float], int] = {}
        out: list[tuple[ProcRef, psutil.Process]] = []
        for proc in psutil.process_iter(["pid", "create_time", "io_counters"]):
            info = proc.info
            if info.get("pid") in self.exclude or info.get("create_time") is None:
                continue
            key = (info["pid"], info["create_time"])
            total = _written(info.get("io_counters"))
            current[key] = total
            if key in self._prev:
                delta = total - self._prev[key]
            elif self._last is not None and info["create_time"] >= self._last - 2.0:
                delta = total  # born since the last sample: everything it wrote is new
            else:
                continue       # already running at the first sample: no delta yet
            if delta <= 0:
                continue
            m = self._metadata(key, proc)
            out.append((ProcRef(
                pid=info["pid"], create_time=info["create_time"], name=m.get("name") or "?",
                exe=m.get("exe") or None, cmdline=list(m.get("cmdline") or []),
                username=m.get("username"), write_bytes=delta, files_touched=0), proc))
        self._prev = current
        self._meta = {k: v for k, v in self._meta.items() if k in current}  # forget dead processes
        self._last = started  # (create_time is only precise to ~1 s, hence the 2 s margin)
        out.sort(key=lambda t: t[0].write_bytes, reverse=True)
        if self.roots:
            for ref, proc in out[: self.open_files_top]:
                ref.files_touched = self._open_files_under_roots(proc)
        self.last_duration = time.time() - started
        return [ref for ref, _ in out]

    def known(self, pid: int) -> Optional[ProcRef]:
        """Identity + metadata of a pid seen in the last samples (it may have exited since)."""
        for (p, ct), m in self._meta.items():
            if p == pid:
                return ProcRef(pid=pid, create_time=ct, name=m.get("name") or "?", exe=m.get("exe"),
                               cmdline=list(m.get("cmdline") or []), username=m.get("username"))
        return None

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
