"""Owner: A. Every action goes through check() first.

Never touch: PID 0/1, kernel threads, the agent itself and ALL its ancestors
(so your own shell / sshd session is safe), and the protected list (config.yaml
response.protected_processes + built-in Linux and Windows lists).
Verify (pid, create_time) before acting: a mismatch is a stale target.
If exe is an interpreter, the thing to quarantine is the script in cmdline,
never the interpreter (see quarantine_target_path).
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Optional

import psutil

from common.config import ROOT
from common.schemas import ProcRef

# Built-in lists are UNIONED with config.yaml, so a short config can never remove them.
DEFAULT_PROTECTED = {
    "systemd", "sshd", "xorg", "gnome-shell", "dockerd", "init", "kthreadd", "dbus-daemon",
    "networkmanager", "containerd", "login", "agetty",
    "system", "csrss.exe", "lsass.exe", "wininit.exe", "services.exe", "explorer.exe",
    "winlogon.exe", "smss.exe", "svchost.exe", "registry",
}
DEFAULT_INTERPRETERS = {"bash", "sh", "dash", "zsh", "node", "perl", "powershell", "pwsh", "python", "python3"}
_PYTHON_RE = re.compile(r"^pythonw?(\d+(\.\d+)*)?$")

# create_time is a float from the OS; allow a small difference between two reads.
IDENTITY_TOLERANCE = 1.0

# Files in these places are never quarantined (system binaries, the agent's own code).
# simulator/ too: benign.py imports ransim.py, and quarantining the repo's copy broke both until a
# release. To see a real move+lock, run a COPY of ransim from outside the repo (eval/run_eval.py
# does this for every attack run).
SYSTEM_DIRS_POSIX = ("/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/etc", "/boot",
                     "/proc", "/sys", "/dev", "/snap")
OWN_CODE_DIRS = ("agent", "common", "response", "engine", "ml", "dashboard", "netsensor", "eval", "deploy",
                 "simulator")


class ActionRefused(Exception):
    """safety.py (or a sanity check) says no. str(e) is the reason."""


class StaleTarget(ActionRefused):
    """The (pid, create_time) pair no longer identifies a running process."""


def _norm(name: Optional[str]) -> str:
    return (name or "").strip().lower()


def _base(path_or_name: Optional[str]) -> str:
    return _norm(os.path.basename((path_or_name or "").replace("\\", "/")))


def response_cfg(cfg: Optional[dict]) -> dict:
    return (cfg or {}).get("response", {}) or {}


def protected_names(cfg: Optional[dict]) -> set[str]:
    return DEFAULT_PROTECTED | {_norm(n) for n in response_cfg(cfg).get("protected_processes", [])}


def interpreter_names(cfg: Optional[dict]) -> set[str]:
    return DEFAULT_INTERPRETERS | {_norm(n) for n in response_cfg(cfg).get("interpreters", [])}


def _strip_exe(name: str) -> str:
    return name[:-4] if name.endswith(".exe") else name


def is_interpreter(name_or_exe: Optional[str], cfg: Optional[dict] = None) -> bool:
    b = _strip_exe(_base(name_or_exe))
    return bool(b) and (b in interpreter_names(cfg) or bool(_PYTHON_RE.match(b)))


def _is_protected_name(name: Optional[str], cfg: Optional[dict]) -> bool:
    b = _base(name)
    if not b:
        return False
    for p in protected_names(cfg):
        if b == p or b == p + ".exe" or b.startswith(p + "-"):  # systemd-logind, sshd-session
            return True
    return False


def own_pids() -> set[int]:
    """The agent's own PID and every ancestor (parent, shell, sshd, systemd)."""
    pids = {os.getpid()}
    try:
        for parent in psutil.Process().parents():
            pids.add(parent.pid)
    except psutil.Error:
        pids.add(os.getppid())
    return pids


def live_process(target: ProcRef) -> psutil.Process:
    """Return the running process that matches (pid, create_time) or raise StaleTarget."""
    try:
        proc = psutil.Process(target.pid)
        ct = proc.create_time()
    except psutil.NoSuchProcess:
        raise StaleTarget("stale target: process not running") from None
    except psutil.Error as e:
        raise ActionRefused(f"cannot inspect pid {target.pid}: {type(e).__name__}") from None
    if abs(ct - target.create_time) > IDENTITY_TOLERANCE:
        raise StaleTarget("stale target: pid reused (create_time differs)")
    try:
        if proc.status() == psutil.STATUS_ZOMBIE:
            raise StaleTarget("stale target: process already dead (zombie)")
    except psutil.NoSuchProcess:
        raise StaleTarget("stale target: process not running") from None
    return proc


def static_refusal(target: ProcRef, cfg: Optional[dict], *, release: bool = False) -> Optional[str]:
    """Checks that need no live process."""
    if target.pid <= 1:
        return f"refused: pid {target.pid} is never touched"
    if not release:
        if target.pid in own_pids():
            return "refused: the agent itself or one of its ancestors"
        if target.pid == 2:
            return "refused: kernel thread"
        for label, n in (("name", target.name), ("exe", target.exe)):
            if _is_protected_name(n, cfg):
                return f"refused: protected process ({label} {_base(n)})"
    return None


def check(target: Optional[ProcRef], cfg: Optional[dict], *, release: bool = False,
          require_live: bool = True) -> Optional[str]:
    """Return a refusal reason, or None if the action is allowed.

    release=True   resume / release actions: only PID 0/1 and the stale check apply.
    require_live=False  (quarantine of a file after the process is dead): static checks only.
    A reason starting with "stale target" means the (pid, create_time) check failed.
    """
    if target is None:
        return "refused: action has no target process"
    reason = static_refusal(target, cfg, release=release)
    if reason:
        return reason
    if not require_live:
        return None
    try:
        proc = live_process(target)
        if not release:
            if proc.ppid() == 2:
                return "refused: kernel thread"
            for label, n in (("name", proc.name()), ("exe", _safe(proc.exe))):
                if _is_protected_name(n, cfg):
                    return f"refused: protected process (live {label} {_base(n)})"
    except ActionRefused as e:
        return str(e)
    except psutil.Error as e:
        return f"refused: cannot inspect process ({type(e).__name__})"
    return None


def _safe(fn):
    try:
        return fn()
    except (psutil.Error, OSError):
        return None


# ---------- which FILE to quarantine ----------
_STOP_FLAGS = {"-c", "-m", "-e", "-command", "-encodedcommand", "-enc", "-ec", "-file"}


def script_from_cmdline(cmdline: list[str], cwd: Optional[str]) -> tuple[Optional[Path], str]:
    """First argument (after the interpreter) that is an existing regular file."""
    args = list(cmdline[1:])
    for i, a in enumerate(args):
        low = a.lower()
        if low == "-file" and i + 1 < len(args):
            args = [args[i + 1]]
            break
        if low in _STOP_FLAGS:
            return None, f"inline code or module ({a}): no script file to quarantine"
    for a in args:
        if a.startswith("-"):
            continue
        p = Path(a)
        if not p.is_absolute():
            if not cwd:
                return None, f"relative script path {a!r} and the working directory is unknown"
            p = Path(cwd) / p
        if p.is_file():
            return p.resolve(), "script found in cmdline"
    return None, "no script file found in cmdline"


def _unsafe_location(path: Path, cfg: Optional[dict]) -> Optional[str]:
    s = str(path)
    if os.name == "nt":
        root = os.environ.get("SystemRoot", r"C:\Windows").lower()
        if s.lower().startswith(root):
            return "inside the Windows system folder"
    else:
        for d in SYSTEM_DIRS_POSIX:
            if s == d or s.startswith(d + "/"):
                return f"inside system folder {d}"
    for d in OWN_CODE_DIRS:
        own = (ROOT / d).resolve()
        if path == own or own in path.parents:
            return f"inside RansomGuard's own code folder {d}/"
    if is_interpreter(path.name, cfg):
        return "it is an interpreter"
    if _is_protected_name(path.name, cfg):
        return "it is a protected program"
    return None


def quarantine_target_path(target: ProcRef, cfg: Optional[dict], cwd: Optional[str] = None
                           ) -> tuple[Optional[Path], str]:
    """The file to move into quarantine, or (None, reason).

    Interpreter (python*, bash, sh, node, perl, powershell, pwsh): the script in cmdline,
    NEVER the interpreter. Otherwise: the executable itself.
    """
    exe = target.exe or (target.cmdline[0] if target.cmdline else None)
    if is_interpreter(target.name, cfg) or is_interpreter(exe, cfg):
        path, why = script_from_cmdline(target.cmdline, cwd)
        if path is None:
            return None, why
    else:
        if not exe:
            return None, "no executable path known"
        path = Path(exe)
        if not path.is_file():
            return None, f"executable {exe} not found (deleted or moved)"
        path = path.resolve()
    bad = _unsafe_location(path, cfg)
    if bad:
        return None, f"refused to quarantine {path}: {bad}"
    return path, "ok"