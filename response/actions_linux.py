"""Owner: A. Process control and isolation on Linux (psutil + nftables).

Same function names as actions_windows.py: suspend, resume, kill, isolate, release_isolation.
These functions do NOT call safety.check(): response/executor.py does, before calling them.

UNVERIFIED on a real system until you run the VM test: the nftables part (nft is not
available where this was developed). The ruleset text and the commands are covered by tests.
"""
from __future__ import annotations

import ipaddress
import shlex
import subprocess
from typing import Callable, Optional

from common.schemas import ProcRef
from response import _proc

TABLE = "ransomguard"
FAMILY = "inet"

Runner = Callable[[list[str], Optional[str]], subprocess.CompletedProcess]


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


def build_ruleset(engine_ip: str, engine_port: int, admin_allow: Optional[list[str]] = None) -> str:
    """nft script. Drops everything except loopback and engine_ip:engine_port.

    `add` + `delete` first makes the script idempotent (works if the table already exists).
    admin_allow: optional "ip:port" entries = TCP between that peer IP and THIS host's local
    port (for example your SSH session during tests). Empty by default.
    """
    ipaddress.ip_address(engine_ip)  # raises on garbage: never build a ruleset from bad input
    if not (0 < int(engine_port) < 65536):
        raise ValueError("bad engine port")
    k = _addr_kw(engine_ip)
    inp = [f'iifname "lo" accept',
           f"{k} saddr {engine_ip} tcp sport {int(engine_port)} accept"]
    out = [f'oifname "lo" accept',
           f"{k} daddr {engine_ip} tcp dport {int(engine_port)} accept"]
    for entry in admin_allow or []:
        ip, _, port = entry.rpartition(":")
        ipaddress.ip_address(ip)
        if not (0 < int(port) < 65536):
            raise ValueError("bad admin port")
        ka = _addr_kw(ip)
        inp.append(f"{ka} saddr {ip} tcp dport {int(port)} accept")
        out.append(f"{ka} daddr {ip} tcp sport {int(port)} accept")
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


def build_auto_release_command(seconds: int) -> list[str]:
    """Detached safety net: survives a crash of the agent. Deletes the table after N seconds."""
    return ["sh", "-c", f"sleep {int(seconds)}; {shlex.join(build_release_command())} 2>/dev/null"]


def isolate(engine_ip: str, engine_port: int, *, admin_allow: Optional[list[str]] = None,
            auto_release_seconds: int = 0, runner: Optional[Runner] = None,
            spawn: Optional[Callable] = None) -> list[list[str]]:
    """Apply the ruleset. Returns the commands that were run (for the detail text and tests).

    auto_release_seconds > 0 starts a detached timer that removes the table: the safety net
    that stops you locking yourself out of the VM while testing.
    """
    run = runner or _real_runner
    script = build_ruleset(engine_ip, engine_port, admin_allow)
    cmds = [["nft", "-f", "-"]]
    r = run(cmds[0], script)
    if r.returncode != 0:
        raise RuntimeError(f"nft failed: {(r.stderr or r.stdout).strip()[:300]}")
    if auto_release_seconds > 0:
        cmd = build_auto_release_command(auto_release_seconds)
        (spawn or _spawn_detached)(cmd)
        cmds.append(cmd)
    return cmds


def _spawn_detached(cmd: list[str]) -> None:
    subprocess.Popen(cmd, start_new_session=True, stdin=subprocess.DEVNULL,
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def is_isolated(runner: Optional[Runner] = None) -> bool:
    r = (runner or _real_runner)(["nft", "list", "table", FAMILY, TABLE], None)
    return r.returncode == 0


def release_isolation(*, runner: Optional[Runner] = None) -> bool:
    """Remove the table. Idempotent. Returns True if a table was removed."""
    run = runner or _real_runner
    if not is_isolated(run):
        return False
    r = run(build_release_command(), None)
    if r.returncode != 0:
        raise RuntimeError(f"nft delete failed: {(r.stderr or r.stdout).strip()[:300]}")
    return True