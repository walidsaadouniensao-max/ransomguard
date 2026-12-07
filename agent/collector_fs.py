"""Owner: B. File events.

Watch config agent.watch_dirs (plus the mounted share) with watchdog and put
(ts, kind, path, dest_path) tuples on a queue. kind: created|modified|deleted|moved.
"""
from queue import Queue


def start(watch_dirs: list[str], q: Queue) -> None:
    raise NotImplementedError
