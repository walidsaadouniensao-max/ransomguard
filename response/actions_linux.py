"""Owner: A. Process control and isolation on Linux (psutil + nftables).

Same function names as actions_windows.py: suspend, resume, kill, isolate, release_isolation.
These functions do NOT call safety.check(): response/executor.py does, before calling them.

Isolation = nftables table `inet ransomguard`, policy drop in and out, except:
  * loopback,
  * the engine (engine_ip:engine_port), so the agent still gets its orders, including the release,
  * admin_allow "ip:port", INBOUND: that peer may connect to THIS host's port (SSH into the VM),
  * allow_out   "ip:port", OUTBOUND: this host may connect to that peer's port (the SMB share).
Checked with real nft in network namespaces: the ruleset applies, re-applies and releases, those
four kinds of connection stay open and everything else is blocked.

Auto-release (the safety net while testing): a transient systemd timer (systemd-run) deletes the
table after N seconds. It runs outside the agent's service, so it also fires when the agent is
restarted or stopped. isolate() and release_isolation() cancel older timers first, so an old
timer can never delete a newer isolation. Without systemd (a manual run in WSL or a container), a
detached `sleep N; nft delete ...` is used instead, cancelled the same way by this process.
"""
from __future__ import annotations

import ipaddress
import os
import shlex
import shutil
import signal
import subprocess
import uuid
from typing import Callable, Optional

from common.schemas import ProcRef
from response import _proc
from response.isolate import parse_endpoint

TABLE = "ransomguard"
FAMILY = "inet"
RELEASE_UNIT_PREFIX = "ransomguard-unisolate"
SUPPORTS_AUTO_RELEASE = True

Runner = Callable[[list[str], Optional[str]], subprocess.CompletedProcess]

_fallback_timer: Optional[subprocess.Popen] = None


def suspend(p: ProcRef) -> None:
    _proc.suspend(p)


def resume(p: ProcRef) -> None:
    _proc.resume(p)


def kill(p: ProcRef) -> None:
    _proc.kill(p)


def _real_runner(cmd: list[str], stdin: Optional[str] = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, input=stdin, capture_output=True, text=True, timeout=15)


def _addr_kw(ip: str) -> str:
    return "ip6" if ipaddress.ip_address(ip).version == 6 else "ip"


def build_ruleset(engine_ip: str, engine_port: int, admin_allow: Optional[list[str]] = None,
                  allow_out: Optional[list[str]] = None) -> str:
    """nft script. Drops everything except loopback, the engine and the two allow lists.

    `add` + `delete` first makes the script idempotent (works if the table already exists).
    Every address is validated first: never build a ruleset from bad input.
    """
    ipaddress.ip_address(engine_ip)
    if not (0 < int(engine_port) < 65536):
        raise ValueError("bad engine port")
    k = _addr_kw(engine_ip)
    inp = ['iifname "lo" accept',
           f"{k} saddr {engine_ip} tcp sport {int(engine_port)} accept"]
    out = ['oifname "lo" accept',
           f"{k} daddr {engine_ip} tcp dport {int(engine_port)} accept"]
    for entry in admin_allow or []:      # peer -> a port of THIS host (SSH into the VM)
        ip, port = parse_endpoint(entry)
        ka = _addr_kw(ip)
        inp.append(f"{ka} saddr {ip} tcp dport {port} accept")
        out.append(f"{ka} daddr {ip} tcp sport {port} accept")
    for entry in allow_out or []:        # this host -> a port of the peer (the SMB share)
        ip, port = parse_endpoint(entry)
        ka = _addr_kw(ip)
        out.append(f"{ka} daddr {ip} tcp dport {port} accept")
        inp.append(f"{ka} saddr {ip} tcp sport {port} accept")
    body_in = "\n    ".join(inp)
    body_out = "\n    ".join(out)
    return f"""add table {FAMILY} {TABLE}
delete table {FAMILY} {TABLE}
table {FAMILY} {TABLE} {{
  chain input {{
    type filter hook input priority -10; policy drop;
    {body_in}
  }}
  chain output {{
    type filter hook output priority -10; policy drop;
    {body_out}
  }}
}}
"""


def build_release_command() -> list[str]:
    return ["nft", "delete", "table", FAMILY, TABLE]


def systemd_available() -> bool:
    return os.path.isdir("/run/systemd/system") and shutil.which("systemd-run") is not None


def build_auto_release_command(seconds: int, *, systemd: bool = True, unit: Optional[str] = None) -> list[str]:
    """The timer that deletes the table after `seconds`.

    systemd: a transient timer unit, outside the agent's cgroup, so stopping or restarting the
    agent's service does not kill it. Each timer gets a unique name; cancel_auto_release() stops
    them all with a glob.
    """
    if systemd:
        unit = unit or f"{RELEASE_UNIT_PREFIX}-{uuid.uuid4().hex[:8]}"
        nft = shutil.which("nft") or "/usr/sbin/nft"
        return ["systemd-run", "--quiet", "--collect", f"--unit={unit}", f"--on-active={int(seconds)}s",
                nft, "delete", "table", FAMILY, TABLE]
    return ["sh", "-c", f"sleep {int(seconds)}; {shlex.join(build_release_command())} 2>/dev/null"]


def build_cancel_auto_release_command() -> list[str]:
    return ["systemctl", "stop", f"{RELEASE_UNIT_PREFIX}-*.timer"]


def cancel_auto_release(runner: Optional[Runner] = None, *, systemd: Optional[bool] = None) -> None:
    """Stop every pending auto-release timer, so it cannot delete a newer isolation. Never raises."""
    global _fallback_timer
    timer, _fallback_timer = _fallback_timer, None
    if timer is not None and timer.poll() is None:
        try:
            os.killpg(timer.pid, signal.SIGKILL)  # the sh and its sleep (own session)
            timer.wait(timeout=2)
        except (OSError, subprocess.TimeoutExpired):
            pass
    if systemd_available() if systemd is None else systemd:
        try:
            (runner or _real_runner)(build_cancel_auto_release_command(), None)  # no timer: harmless
        except (OSError, subprocess.SubprocessError):
            pass


def isolate(engine_ip: str, engine_port: int, *, admin_allow: Optional[list[str]] = None,
            allow_out: Optional[list[str]] = None, auto_release_seconds: int = 0,
            runner: Optional[Runner] = None, spawn: Optional[Callable] = None,
            systemd: Optional[bool] = None) -> list[list[str]]:
    """Apply the ruleset. Returns the commands that were run (for the detail text and tests).

    auto_release_seconds > 0 also starts the timer. If the timer cannot be started, the isolation
    is undone and this raises: never leave a host isolated without its safety net.
    """
    global _fallback_timer
    run = runner or _real_runner
    use_systemd = systemd_available() if systemd is None else systemd
    script = build_ruleset(engine_ip, engine_port, admin_allow, allow_out)  # validates everything
    cancel_auto_release(run, systemd=use_systemd)  # an older timer must not delete this isolation
    cmds = [["nft", "-f", "-"]]
    r = run(cmds[0], script)
    if r.returncode != 0:
        raise RuntimeError(f"nft failed: {(r.stderr or r.stdout).strip()[:300]}")
    if auto_release_seconds > 0:
        cmd = build_auto_release_command(auto_release_seconds, systemd=use_systemd)
        if use_systemd:
            t = run(cmd, None)
            if t.returncode != 0:
                run(build_release_command(), None)
                raise RuntimeError("auto-release timer failed, isolation undone: "
                                   f"{(t.stderr or t.stdout).strip()[:200]}")
        else:
            _fallback_timer = (spawn or _spawn_detached)(cmd)
        cmds.append(cmd)
    return cmds


def _spawn_detached(cmd: list[str]) -> subprocess.Popen:
    return subprocess.Popen(cmd, start_new_session=True, stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def is_isolated(runner: Optional[Runner] = None) -> bool:
    r = (runner or _real_runner)(["nft", "list", "table", FAMILY, TABLE], None)
    return r.returncode == 0


def release_isolation(*, runner: Optional[Runner] = None, systemd: Optional[bool] = None) -> bool:
    """Cancel the timer and remove the table. Idempotent. Returns True if a table was removed."""
    run = runner or _real_runner
    cancel_auto_release(run, systemd=systemd)
    if not is_isolated(run):
        return False
    r = run(build_release_command(), None)
    if r.returncode != 0:
        raise RuntimeError(f"nft delete failed: {(r.stderr or r.stdout).strip()[:300]}")
    return True
