"""Owner: B. THE feature builder, used for training AND live detection (B2.5).

Never compute features anywhere else: A's ml/record_baseline.py uses this module
(build_window / Windower / record) so training and live numbers are identical.

  build_window(events, proc_samples, window_start) -> HostFeatures
      events       FileEvent(ts, kind, path, dest_path) from collector_fs
      proc_samples ProcRef deltas from collector_proc taken during the window

How each HostFeatures field is computed (events outside the window are ignored):
  files_created / files_modified / files_deleted  distinct paths per event kind
  files_renamed        distinct source paths of "moved" events
  ext_changes          renames whose extension changes (report.docx -> report.docx.locked),
                       plus "write new file + delete original" pairs (X.docx deleted and
                       X.docx.locked created in the same folder). Renames FROM a temp
                       file (~WRL123.tmp -> report.docx, Office "save") are not counted.
                       rsync writes .report.docx.Ab12Cd, then renames it to report.docx:
                       that is ONE created file, not a modification, a rename or an
                       extension change (a backup used to look like an attack)
  distinct_dirs        distinct parent folders of every path seen
  bytes_written        current size of every file created/modified/renamed-to
  mean_write_entropy   Shannon entropy (bits/byte) of the first 64 KB of up to 20 of those
  high_entropy_writes  files (most recent first), skipping already-compressed extensions;
                       high = entropy > entropy_threshold (7.5)
  canary_hits          distinct canary paths touched (agent/canary.py)
  ransom_note_seen     a created/modified file whose name looks like a ransom note
  top_procs            top 3 processes of the window. With auditd (agent/collector_attr.py):
                       EXACT, ranked by distinct watched files each process touched.
                       Without it: top writers by psutil I/O delta (a heuristic, because
                       watchdog cannot tell which process wrote a file)
"""
from __future__ import annotations

import argparse
import json
import math
import os
import re
import time
from collections import Counter
from pathlib import Path
from queue import Queue
from typing import Iterable, NamedTuple, Optional

from common.schemas import HostFeatures, ProcRef
from common.timeutil import WINDOW_SECONDS, window_start as align

from agent.canary import is_canary

AGENT_VERSION = "0.2.0"

# Defaults mirror config.yaml (agent.*). The agent passes the real config values.
DEFAULT_CANARY_NAMES = [".~budget_2026.xlsx", "000_contracts.docx"]
DEFAULT_SKIP_ENTROPY_EXT = [".zip", ".7z", ".gz", ".jpg", ".png", ".mp4", ".pdf"]
DEFAULT_ENTROPY_THRESHOLD = 7.5
ENTROPY_MAX_FILES = 20
ENTROPY_READ_BYTES = 64 * 1024
TOP_PROCS = 3
TEMP_SUFFIXES = {".tmp", ".temp", ".part", ".crdownload", ".swp", ".partial"}
RANSOM_NOTE_RE = re.compile(
    r"(restore|decrypt|recover_files|ransom|unlock|how_to_back).*\.(txt|html?|hta|rtf)$",
    re.IGNORECASE,
)


def shannon_entropy(data: bytes) -> float:
    """Bits per byte, 0.0 (constant) to 8.0 (random / encrypted)."""
    if not data:
        return 0.0
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values())


def file_entropy(path: str, limit: int = ENTROPY_READ_BYTES) -> Optional[float]:
    try:
        with open(path, "rb") as f:
            data = f.read(limit)
    except OSError:
        return None
    return shannon_entropy(data) if data else None


def is_ransom_note(path: str) -> bool:
    return bool(RANSOM_NOTE_RE.search(os.path.basename(path)))


def _is_temp(path: str) -> bool:
    name = os.path.basename(path)
    return name.startswith("~") or Path(name).suffix.lower() in TEMP_SUFFIXES


def _is_rsync_temp(src: str, dest: str) -> bool:
    """rsync's own temp name for dest: same folder, "." + name + "." + 6 random characters."""
    if os.path.dirname(src) != os.path.dirname(dest):
        return False
    name, _, rnd = os.path.basename(src).rpartition(".")
    return name == "." + os.path.basename(dest).removeprefix(".") and len(rnd) == 6 and rnd.isalnum()


def _ext_changed(src: str, dest: str) -> bool:
    if _is_temp(src):
        return False
    return Path(src).suffix.lower() != Path(dest).suffix.lower()


def aggregate_procs(samples: Iterable[ProcRef], k: int = TOP_PROCS) -> list[ProcRef]:
    """Sum write deltas per (pid, create_time); keep the top k writers."""
    agg: dict[tuple[int, float], ProcRef] = {}
    for s in samples:
        key = (s.pid, s.create_time)
        if key in agg:
            a = agg[key]
            a.write_bytes += s.write_bytes
            a.files_touched = max(a.files_touched, s.files_touched)
        else:
            agg[key] = s.model_copy()
    top = sorted(agg.values(), key=lambda p: p.write_bytes, reverse=True)
    return [p for p in top[:k] if p.write_bytes > 0]


class Attributed(NamedTuple):
    """One file operation with the EXACT process that did it (from agent/collector_attr.py)."""
    ts: float
    proc: ProcRef            # identity resolved when the event arrived (pid, create_time, cmdline...)
    paths: list[str]


def top_from_attr(attr: Iterable[Attributed], proc_samples: Iterable[ProcRef],
                  k: int = TOP_PROCS) -> list[ProcRef]:
    """Rank processes by the number of distinct watched files they touched (exact),
    then by bytes written (from the psutil samples of the same process)."""
    files: dict[tuple[int, float], set] = {}
    procs: dict[tuple[int, float], ProcRef] = {}
    for a in attr:
        key = (a.proc.pid, a.proc.create_time)
        files.setdefault(key, set()).update(a.paths)
        procs.setdefault(key, a.proc)
    written: dict[tuple[int, float], int] = {}
    for s in proc_samples:
        written[(s.pid, s.create_time)] = written.get((s.pid, s.create_time), 0) + s.write_bytes
    refs = [procs[key].model_copy(update={"files_touched": len(paths),
                                          "write_bytes": written.get(key, procs[key].write_bytes)})
            for key, paths in files.items()]
    refs.sort(key=lambda r: (r.files_touched, r.write_bytes), reverse=True)
    return refs[:k]


def build_window(events: list, proc_samples: list[ProcRef], window_start: float,
                 host_id: str = "victim-ubuntu", *,
                 canary_names: Optional[list[str]] = None,
                 skip_entropy_ext: Optional[list[str]] = None,
                 entropy_threshold: float = DEFAULT_ENTROPY_THRESHOLD,
                 window_seconds: int = WINDOW_SECONDS,
                 attr: Optional[list[Attributed]] = None) -> HostFeatures:
    canary_names = DEFAULT_CANARY_NAMES if canary_names is None else canary_names
    skip = {e.lower() for e in (DEFAULT_SKIP_ENTROPY_EXT if skip_entropy_ext is None else skip_entropy_ext)}
    end = window_start + window_seconds
    evs = sorted((e for e in events if window_start <= e.ts < end), key=lambda e: e.ts)

    # rsync temp file -> the file it becomes. An existing file moved to such a name is no copy.
    moved_to = {e.dest_path for e in evs if e.kind == "moved"}
    copies = {e.path: e.dest_path for e in evs if e.kind == "moved" and e.dest_path
              and e.path not in moved_to and _is_rsync_temp(e.path, e.dest_path)}

    created, modified, deleted, moved_src = set(), set(), set(), set()
    dirs, canaries = set(), set()
    written: dict[str, float] = {}  # final path -> last write ts
    ext_changes = 0
    note = False
    for e in evs:
        paths = [e.path] + ([e.dest_path] if e.dest_path else [])
        for p in paths:
            dirs.add(os.path.dirname(p))
            if is_canary(p, canary_names):
                canaries.add(p)
        if e.path in copies:                    # one new file, whatever rsync did to write it
            created.add(copies[e.path])
            if e.kind == "moved":
                written[e.dest_path] = e.ts
        elif e.kind == "created":
            created.add(e.path)
            written[e.path] = e.ts
        elif e.kind == "modified":
            modified.add(e.path)
            written[e.path] = e.ts
        elif e.kind == "deleted":
            deleted.add(e.path)
            written.pop(e.path, None)
        elif e.kind == "moved" and e.dest_path:
            moved_src.add(e.path)
            if _ext_changed(e.path, e.dest_path):
                ext_changes += 1
            written.pop(e.path, None)
            written[e.dest_path] = e.ts
        for p in paths[-1:]:
            if e.kind != "deleted" and is_ransom_note(p):
                note = True

    # "write X.locked, delete X" style (no rename event)
    for c in created:
        parent, name = os.path.dirname(c), os.path.basename(c)
        stem = os.path.join(parent, os.path.splitext(name)[0])
        if stem != c and stem in deleted and not _is_temp(stem):
            ext_changes += 1

    bytes_written = 0
    entropies = []
    recent = sorted(written.items(), key=lambda kv: kv[1], reverse=True)
    for path, _ts in recent:
        try:
            if not os.path.isfile(path):
                continue
            bytes_written += os.path.getsize(path)
        except OSError:
            continue
        if len(entropies) < ENTROPY_MAX_FILES and Path(path).suffix.lower() not in skip:
            h = file_entropy(path)
            if h is not None:
                entropies.append(h)

    return HostFeatures(
        host_id=host_id,
        window_start=float(window_start),
        window_end=float(end),
        files_modified=len(modified),
        files_created=len(created),
        files_deleted=len(deleted),
        files_renamed=len(moved_src),
        ext_changes=ext_changes,
        distinct_dirs=len(dirs),
        bytes_written=bytes_written,
        mean_write_entropy=round(sum(entropies) / len(entropies), 4) if entropies else 0.0,
        high_entropy_writes=sum(1 for h in entropies if h > entropy_threshold),
        canary_hits=len(canaries),
        ransom_note_seen=note,
        top_procs=_top_procs(attr, proc_samples, window_start, end),
        agent_version=AGENT_VERSION,
    )


def _top_procs(attr, proc_samples, start: float, end: float) -> list[ProcRef]:
    """Exact attribution when auditd saw writes in this window, psutil heuristic otherwise."""
    inside = [a for a in (attr or []) if start <= a.ts < end]
    if inside:
        return top_from_attr(inside, proc_samples)
    return aggregate_procs(proc_samples)


class Windower:
    """Buffers events and process samples, emits one HostFeatures per closed
    10 s window (empty windows included: the ML needs the quiet ones too)."""

    def __init__(self, host_id: str, start_ts: Optional[float] = None, **build_kwargs) -> None:
        self.host_id = host_id
        self.kw = build_kwargs
        self.size = build_kwargs.get("window_seconds", WINDOW_SECONDS)
        self.ws = align(start_ts if start_ts is not None else time.time(), self.size)
        self.events: list = []
        self.samples: list[tuple[float, ProcRef]] = []
        self.attr: list[Attributed] = []

    def add_events(self, events: Iterable) -> None:
        self.events.extend(events)

    def add_samples(self, ts: float, refs: Iterable[ProcRef]) -> None:
        self.samples.extend((ts, r) for r in refs)

    def add_attr(self, items: Iterable[Attributed]) -> None:
        self.attr.extend(items)

    def flush(self, now: float) -> list[HostFeatures]:
        out = []
        while self.ws + self.size <= now:
            end = self.ws + self.size
            evs = [e for e in self.events if e.ts < end]
            procs = [r for ts, r in self.samples if self.ws <= ts < end]
            attr = [a for a in self.attr if self.ws <= a.ts < end]
            out.append(build_window(evs, procs, self.ws, self.host_id, attr=attr, **self.kw))
            self.attr = [a for a in self.attr if a.ts >= end]
            self.events = [e for e in self.events if e.ts >= end]
            self.samples = [(ts, r) for ts, r in self.samples if ts >= end]
            self.ws = end
        return out


def record(out_path: str, duration: float, watch_dirs: list[str], host_id: str,
           canary_names: list[str], skip_entropy_ext: list[str],
           entropy_threshold: float) -> int:
    """Record mode for A's baseline: live collectors -> HostFeatures JSONL."""
    from agent import collector_fs
    from agent.collector_proc import ProcSampler

    q: Queue = Queue()
    observers = collector_fs.start(watch_dirs, q)
    sampler = ProcSampler(watch_dirs)
    sampler.sample()  # prime the deltas
    win = Windower(host_id, canary_names=canary_names, skip_entropy_ext=skip_entropy_ext,
                   entropy_threshold=entropy_threshold)
    Path(out_path).parent.mkdir(parents=True, exist_ok=True)
    n = 0
    stop_at = time.time() + duration
    try:
        with open(out_path, "a", encoding="utf-8") as f:
            while time.time() < stop_at:
                time.sleep(1.0)
                now = time.time()
                win.add_events(collector_fs.drain(q))
                win.add_samples(now, sampler.sample())
                for hf in win.flush(now):
                    f.write(hf.model_dump_json() + "\n")
                    f.flush()
                    n += 1
                    print(f"[record] window {hf.window_start:.0f}: modified={hf.files_modified} "
                          f"created={hf.files_created} entropy={hf.mean_write_entropy}")
    except KeyboardInterrupt:
        pass
    finally:
        collector_fs.stop(observers)
    return n


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(description="RansomGuard feature recorder (baseline JSONL)")
    p.add_argument("--record", required=True, help="output JSONL, e.g. data/baseline/office.jsonl")
    p.add_argument("--duration", type=float, default=3600, help="seconds (Ctrl+C stops early)")
    p.add_argument("--watch", nargs="*", help="override config agent.watch_dirs")
    a = p.parse_args(argv)

    from common.config import load_config

    cfg = load_config()["agent"]
    n = record(a.record, a.duration, a.watch or cfg["watch_dirs"], cfg["host_id"],
               cfg["canary_names"], cfg["skip_entropy_ext"], cfg["entropy_threshold"])
    print(f"[record] {n} windows written to {a.record}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
