"""Owner: B. Exact process attribution with the Linux audit system (auditd).

Why: watchdog (inotify / ReadDirectoryChangesW) says WHICH file changed but never
WHICH PROCESS changed it, and psutil I/O counters are per process, not per file.
Matching the two is a guess that busy apps (browser, IDE, services) can win.
The kernel audit subsystem logs every write/create/rename/delete under a watched
folder together with the pid, exe and command line of the process that did it,
even if that process has already exited (fast ransomware).

How:
  1. start(): `auditctl -w <dir> -p wa -k ransomguard` for each watched dir
     (recursive watch on writes and attribute changes), then follow
     /var/log/audit/audit.log from its current end.
  2. poll(): reads the new lines, groups the records of each audit event
     (SYSCALL + CWD + PATH... + PROCTITLE share the same msg=audit(ts:serial) id)
     and returns one AttrEvent per event: who (pid, exe, comm, cmdline) did what
     (syscall) to which files (paths).
  3. stop(): removes the audit rules again.

Requirements: Linux, root (the agent service runs as root), `sudo apt install auditd`.
If any of that is missing, available() says why and the agent falls back to the
psutil heuristic (agent/collector_proc.py), so Windows keeps working as before.

Limits: only local processes are seen. A ransomware running on ANOTHER machine
and writing through the SMB share is invisible here (the network sensor covers it).
"""
from __future__ import annotations

import logging
import os
import re
import shutil
import subprocess
import time
from typing import Callable, NamedTuple, Optional

log = logging.getLogger("ransomguard.agent.attr")

AUDIT_KEY = "ransomguard"
AUDIT_LOG = "/var/log/audit/audit.log"
FIELD_RE = re.compile(r'(\w+)=("[^"]*"|\S+)')
ID_RE = re.compile(r"msg=audit\((\d+\.\d+):(\d+)\)")
HEX_RE = re.compile(r"^[0-9A-Fa-f]+$")
STRING_FIELDS = {"name", "exe", "comm", "cwd", "proctitle", "key"}
FILE_NAMETYPES = {"NORMAL", "CREATE", "DELETE", "UNKNOWN"}
# x86_64 numbers, used when log_format is RAW (no enriched SYSCALL=name field)
SYSCALL_NAMES = {"2": "open", "257": "openat", "85": "creat", "82": "rename", "264": "renameat",
                 "316": "renameat2", "87": "unlink", "263": "unlinkat", "76": "truncate",
                 "77": "ftruncate", "90": "chmod", "268": "fchmodat", "92": "chown", "260": "fchownat"}


class AttrEvent(NamedTuple):
    ts: float                # kernel time of the syscall (UTC epoch)
    pid: int
    ppid: int
    uid: int
    comm: str                # short process name, e.g. "python3"
    exe: str                 # binary, e.g. /usr/bin/python3.12
    cmdline: list[str]       # from PROCTITLE (script path for interpreters)
    syscall: str             # openat, rename, unlink...
    paths: list[str]         # absolute files touched (no parent dirs)


def _decode(field: str, value: str) -> str:
    """auditd quotes plain strings and hex-encodes the ones with spaces/special chars."""
    if value.startswith('"') and value.endswith('"'):
        return value[1:-1]
    if field in STRING_FIELDS and value != "(null)" and len(value) % 2 == 0 and HEX_RE.match(value):
        try:
            return bytes.fromhex(value).decode("utf-8", errors="replace")
        except ValueError:
            return value
    return value


def parse_fields(line: str) -> dict[str, str]:
    raw = line.split("\x1d", 1)[0]  # drop the ENRICHED part (ARCH=..., UID="root"...)
    return {k: _decode(k, v) for k, v in FIELD_RE.findall(raw)}


def build_event(records: list[dict], key: str = AUDIT_KEY) -> Optional[AttrEvent]:
    """Turn the records of ONE audit event into an AttrEvent (None if not ours)."""
    sysc = next((r for r in records if r.get("type") == "SYSCALL"), None)
    if sysc is None or sysc.get("key") != key or sysc.get("success") == "no":
        return None
    cwd = next((r.get("cwd", "") for r in records if r.get("type") == "CWD"), "")
    title = next((r.get("proctitle", "") for r in records if r.get("type") == "PROCTITLE"), "")
    paths = []
    for r in sorted((r for r in records if r.get("type") == "PATH"), key=lambda r: int(r.get("item", 0))):
        name = r.get("name", "(null)")
        if name == "(null)" or r.get("nametype") not in FILE_NAMETYPES:
            continue  # PARENT = the folder that holds the file
        p = os.path.normpath(name if os.path.isabs(name) or not cwd else os.path.join(cwd, name))
        if p not in paths:
            paths.append(p)
    if not paths:
        return None
    return AttrEvent(
        ts=float(sysc["_ts"]), pid=int(sysc.get("pid", 0)), ppid=int(sysc.get("ppid", 0)),
        uid=int(sysc.get("uid", -1)) if sysc.get("uid", "").isdigit() else -1,
        comm=sysc.get("comm", "?"), exe=sysc.get("exe", ""),
        cmdline=[a for a in title.split("\x00") if a] if title else [],
        syscall=sysc.get("SYSCALL") or SYSCALL_NAMES.get(sysc.get("syscall", ""), sysc.get("syscall", "")),
        paths=paths)


class AuditParser:
    """Incremental parser: feed lines, get complete AttrEvents back.

    The records of one event are written one after the other; an event is complete
    once a record with a later serial number appears, or after `settle` seconds."""

    def __init__(self, key: str = AUDIT_KEY, settle: float = 0.3,
                 clock: Callable[[], float] = time.time) -> None:
        self.key = key
        self.settle = settle
        self.clock = clock
        self.pending: dict[int, list[dict]] = {}
        self.first_seen: dict[int, float] = {}

    def feed(self, lines) -> list[AttrEvent]:
        out = []
        for line in lines:
            m = ID_RE.search(line)
            if not m:
                continue
            serial = int(m.group(2))
            rec = parse_fields(line)
            rec["_ts"] = m.group(1)
            # SYSCALL has its own "syscall=" number; keep the enriched name if present
            if rec.get("type") == "SYSCALL" and "\x1d" in line:
                enr = dict(FIELD_RE.findall(line.split("\x1d", 1)[1]))
                if "SYSCALL" in enr:
                    rec["SYSCALL"] = enr["SYSCALL"]
            self.pending.setdefault(serial, []).append(rec)
            self.first_seen.setdefault(serial, self.clock())
            if rec.get("type") == "EOE":
                out += self._finish(serial)
            for older in [s for s in self.pending if s < serial]:
                out += self._finish(older)
        return out

    def flush(self, force: bool = False) -> list[AttrEvent]:
        now = self.clock()
        out = []
        for s in sorted(self.pending):
            if force or now - self.first_seen[s] >= self.settle:
                out += self._finish(s)
        return out

    def _finish(self, serial: int) -> list[AttrEvent]:
        recs = self.pending.pop(serial, [])
        self.first_seen.pop(serial, None)
        ev = build_event(recs, self.key)
        return [ev] if ev else []


class LogFollower:
    """`tail -F` for the audit log: survives log rotation."""

    def __init__(self, path: str, from_end: bool = True) -> None:
        self.path = path
        self.f = None
        self.inode = None
        self.buf = ""
        self._open(from_end)

    def _open(self, from_end: bool) -> None:
        self.f = open(self.path, "r", encoding="utf-8", errors="replace")
        self.inode = os.fstat(self.f.fileno()).st_ino
        if from_end:
            self.f.seek(0, os.SEEK_END)

    def read_lines(self) -> list[str]:
        try:
            st = os.stat(self.path)
            if st.st_ino != self.inode or st.st_size < self.f.tell():  # rotated or truncated
                data = self.f.read()      # finish the old file first
                self.f.close()
                self._open(from_end=False)
                self.buf += data
        except FileNotFoundError:
            pass
        self.buf += self.f.read()
        lines = self.buf.split("\n")
        self.buf = lines.pop()  # keep a half-written last line for next time
        return lines

    def close(self) -> None:
        if self.f:
            self.f.close()


class Resolver:
    """Turns the pid of an audit event into a full ProcRef (pid, create_time, cmdline...).

    Called as soon as the event is read (< 1 s after the syscall), while the process
    is usually still alive. A process that already exited (ransim --mode fast lives
    0.1 s on Linux) is looked up in the psutil sampler's cache, and otherwise gets
    create_time=0.0: the alert still names it exactly (exe + cmdline from the audit
    log), and A's safety check refuses to act on it, which is right since it is gone."""

    def __init__(self, known: Optional[Callable[[int], object]] = None, ttl: float = 60.0) -> None:
        self.known = known
        self.ttl = ttl
        self.cache: dict[int, tuple[float, object]] = {}

    def resolve(self, ev: AttrEvent):
        from common.schemas import ProcRef
        import psutil

        hit = self.cache.get(ev.pid)
        if hit and time.time() - hit[0] < self.ttl and hit[1].create_time <= ev.ts + 1.0:
            return hit[1]
        ref = None
        try:
            p = psutil.Process(ev.pid)
            ct = p.create_time()
            if ct <= ev.ts + 1.0:  # same process (a reused pid would be newer than the event)
                with p.oneshot():
                    ref = ProcRef(pid=ev.pid, create_time=ct, name=p.name(), exe=p.exe() or ev.exe,
                                  cmdline=p.cmdline() or ev.cmdline, username=p.username())
        except (psutil.Error, OSError):
            pass
        if ref is None and self.known:
            ref = self.known(ev.pid)
        if ref is None:
            ref = ProcRef(pid=ev.pid, create_time=0.0, name=ev.comm, exe=ev.exe or None,
                          cmdline=ev.cmdline)
        self.cache[ev.pid] = (time.time(), ref)
        return ref


def available(log_path: str = AUDIT_LOG) -> Optional[str]:
    """None if auditd attribution can run here, otherwise the reason it cannot."""
    if not sys_is_linux():
        return "not Linux"
    if os.geteuid() != 0:
        return "not running as root"
    if not shutil.which("auditctl"):
        return "auditctl not found (sudo apt install auditd)"
    if not os.path.exists(log_path):
        return f"{log_path} not found (is auditd running? sudo systemctl enable --now auditd)"
    return _daemon_problem()


def _daemon_problem() -> Optional[str]:
    """The log file can exist while auditd is stopped; then no new events ever arrive.
    `auditctl -s` reports the daemon pid (0 = no daemon) and whether auditing is enabled."""
    try:
        code, out = _auditctl(["-s"])
    except OSError as exc:
        return f"auditctl -s failed: {exc}"
    if code != 0:
        return f"auditctl -s failed: {out}"
    status = dict(line.split(None, 1) for line in out.splitlines() if len(line.split(None, 1)) == 2)
    if status.get("pid", "0").strip() == "0":
        return "auditd is not running (sudo systemctl enable --now auditd)"
    if status.get("enabled", "1").strip() == "0":
        return "kernel auditing is disabled (sudo auditctl -e 1)"
    return None


def sys_is_linux() -> bool:
    return os.name == "posix" and os.uname().sysname == "Linux"


def _auditctl(args: list[str]) -> tuple[int, str]:
    p = subprocess.run(["auditctl", *args], capture_output=True, text=True, check=False)
    return p.returncode, (p.stdout + p.stderr).strip()


class AuditAttributor:
    def __init__(self, watch_dirs: list[str], key: str = AUDIT_KEY, log_path: str = AUDIT_LOG,
                 exclude_pids: Optional[set[int]] = None,
                 run: Callable[[list[str]], tuple[int, str]] = _auditctl) -> None:
        self.dirs = [os.path.abspath(os.path.expanduser(d)) for d in watch_dirs]
        self.key = key
        self.log_path = log_path
        self.exclude = exclude_pids if exclude_pids is not None else {os.getpid()}
        self.run = run
        self.parser = AuditParser(key)
        self.follower: Optional[LogFollower] = None
        self.ruled: list[str] = []

    def start(self) -> None:
        self.follower = LogFollower(self.log_path, from_end=True)
        for d in self.dirs:
            if not os.path.isdir(d):
                log.warning("audit: %s does not exist, not watched", d)
                continue
            rc, msg = self.run(["-w", d, "-p", "wa", "-k", self.key])
            if rc != 0 and "exist" not in msg.lower():
                log.error("audit rule for %s failed: %s", d, msg)
                continue
            self.ruled.append(d)
            log.info("audit watch on %s (key=%s)", d, self.key)

    def poll(self) -> list[AttrEvent]:
        if self.follower is None:
            return []
        events = self.parser.feed(self.follower.read_lines()) + self.parser.flush()
        return [e for e in events if e.pid not in self.exclude]

    def stop(self) -> None:
        for d in self.ruled:
            self.run(["-W", d, "-p", "wa", "-k", self.key])
        self.ruled = []
        if self.follower:
            self.follower.close()
            self.follower = None


def start(watch_dirs: list[str], exclude_pids: Optional[set[int]] = None,
          log_path: str = AUDIT_LOG) -> Optional[AuditAttributor]:
    """Start auditd attribution, or return None (with a log line) if unavailable."""
    reason = available(log_path)
    if reason:
        log.warning("exact attribution off (%s): using the psutil heuristic", reason)
        return None
    attr = AuditAttributor(watch_dirs, log_path=log_path, exclude_pids=exclude_pids)
    attr.start()
    if not attr.ruled:
        log.warning("no audit rule could be added: using the psutil heuristic")
        attr.stop()
        return None
    return attr
