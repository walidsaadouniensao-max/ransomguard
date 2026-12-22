"""Owner: C. Follow Zeek's JSON log files and return the new events.

Handles files that do not exist yet, partial last lines, and rotation (the inode changes
or the file becomes smaller). By default it starts at the END of existing files, so a restart
does not replay history; use from_start=True for tests and for replaying a recorded run.
"""
import os
from pathlib import Path

from netsensor.net_features import parse_lines

LOGS = {"conn": "conn.log", "dns": "dns.log", "smb_files": "smb_files.log"}


class _Follow:
    def __init__(self, path: Path, name: str, from_start: bool) -> None:
        self.path, self.name, self.from_start = path, name, from_start
        self.inode = None
        self.offset = 0
        self.partial = b""

    def read_new(self) -> list[dict]:
        try:
            st = self.path.stat()
        except FileNotFoundError:
            self.from_start = True                   # created while we run: every line is new
            return []
        if self.inode is None:                       # first time we see the file
            self.inode = st.st_ino
            self.offset = 0 if self.from_start else st.st_size
        elif st.st_ino != self.inode or st.st_size < self.offset:   # rotated or truncated
            self.inode, self.offset, self.partial = st.st_ino, 0, b""
        if st.st_size == self.offset:
            return []
        with open(self.path, "rb") as f:
            f.seek(self.offset)
            chunk = f.read()
            self.offset = f.tell()
        data = self.partial + chunk
        *lines, self.partial = data.split(b"\n")
        return parse_lines((ln.decode("utf-8", "replace") for ln in lines), self.name)


class LogTailer:
    def __init__(self, directory: str, from_start: bool = False) -> None:
        d = Path(directory)
        self.follows = [_Follow(d / fname, name, from_start) for name, fname in LOGS.items()]

    def read_new(self) -> list[dict]:
        events: list[dict] = []
        for f in self.follows:
            events.extend(f.read_new())
        return events
