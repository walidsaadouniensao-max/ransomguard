"""Owner: B. File events (B2.1).

Watches config agent.watch_dirs (plus the mounted share) with watchdog and puts
FileEvent(ts, kind, path, dest_path) tuples on a queue.
kind is one of: created | modified | deleted | moved (dest_path is set only for moved).

Limits (documented for the report):
  * watchdog does not say WHICH process touched a file. Attribution is done
    separately from collector_proc (top writers in the same window).
  * inotify (Linux) does not see changes made by OTHER machines on a CIFS/SMB
    mount. Pass such folders in `poll_dirs`: they use a PollingObserver
    (slower, scans every `poll_interval` seconds) instead of the native one.
  * One write often produces several "modified" events: features.py counts
    distinct paths, not raw events.
"""
from __future__ import annotations

import logging
import os
import time
from pathlib import Path
from queue import Queue
from typing import Callable, NamedTuple, Optional

from watchdog.events import FileSystemEvent, FileSystemEventHandler
from watchdog.observers import Observer
from watchdog.observers.polling import PollingObserver

log = logging.getLogger("ransomguard.agent.fs")

KINDS = ("created", "modified", "deleted", "moved")


class FileEvent(NamedTuple):
    ts: float                 # UTC epoch seconds (contract C11)
    kind: str                 # created | modified | deleted | moved
    path: str                 # absolute path
    dest_path: Optional[str] = None  # new path, only for "moved"


def _str(p) -> str:
    return os.fsdecode(p) if isinstance(p, bytes) else str(p)


class QueueHandler(FileSystemEventHandler):
    """Turns watchdog events into FileEvent tuples. Directory events are dropped."""

    def __init__(self, q: Queue, ignore: Optional[Callable[[str], bool]] = None) -> None:
        super().__init__()
        self.q = q
        self.ignore = ignore or (lambda _p: False)

    def on_any_event(self, event: FileSystemEvent) -> None:
        if event.is_directory or event.event_type not in KINDS:
            return  # skips "opened", "closed", "closed_no_write" and folders
        path = _str(event.src_path)
        dest = _str(event.dest_path) if event.event_type == "moved" else None
        if self.ignore(path) and (dest is None or self.ignore(dest)):
            return
        self.q.put(FileEvent(time.time(), event.event_type, path, dest))


def start(watch_dirs: list[str], q: Queue, poll_dirs: Optional[list[str]] = None,
          ignore: Optional[Callable[[str], bool]] = None,
          poll_interval: float = 1.0) -> list:
    """Start watching (recursively) and return the running observers.

    Missing folders are skipped with a warning, so the same config works on the
    VM and on a dev laptop. Stop with stop(observers).
    """
    handler = QueueHandler(q, ignore)
    observers = []
    for dirs, factory in ((watch_dirs, Observer), (poll_dirs or [], None)):
        for d in dirs:
            p = Path(d).expanduser()
            if not p.is_dir():
                log.warning("watch dir %s does not exist, skipped", p)
                continue
            obs = factory() if factory else PollingObserver(timeout=poll_interval)
            obs.schedule(handler, str(p), recursive=True)
            obs.daemon = True
            obs.start()
            observers.append(obs)
            log.info("watching %s (%s)", p, type(obs).__name__)
    return observers


def stop(observers: list) -> None:
    for obs in observers:
        obs.stop()
    for obs in observers:
        obs.join(timeout=5)


def drain(q: Queue) -> list[FileEvent]:
    """Take everything currently on the queue (non-blocking)."""
    out = []
    while not q.empty():
        out.append(q.get_nowait())
    return out
