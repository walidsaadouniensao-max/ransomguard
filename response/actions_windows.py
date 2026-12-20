"""Owner: A. Process control and isolation on Windows (psutil + netsh advfirewall).

Same function names as actions_linux.py. Safety checks are done by executor.py.

UNVERIFIED: written without a Windows machine. Only the command text is tested (see
tests/unit/test_actions_windows.py). Test it with isolation DISABLED unless you have a VM
with a console you can reach (the plan: Windows VM on day 6, optional).
"""
from __future__ import annotations

import ipaddress
import os
import subprocess
from pathlib import Path
from typing import Callable, Optional

from common.schemas import ProcRef
from response import _proc

RULE_OUT = "RansomGuard-allow-engine-out"
RULE_IN = "RansomGuard-allow-engine-in"

Runner = Callable[[list[str]], subprocess.CompletedProcess]


def suspend(p: ProcRef) -> None:
    _proc.suspend(p)


def resume(p: ProcRef) -> None:
    _proc.resume(p)


def kill(p: ProcRef) -> None:
    _proc.kill(p)


def state_dir() -> Path:
    base = os.environ.get("ProgramData") or str(Path.home())
    return Path(base) / "RansomGuard"


def backup_path() -> Path:
    return state_dir() / "firewall_before.wfw"


def _real_runner(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=30)


def build_isolate_commands(engine_ip: str, engine_port: int, backup: Path) -> list[list[str]]:
    ipaddress.ip_address(engine_ip)
    port = str(int(engine_port))
    nf = ["netsh", "advfirewall"]
    return [
        nf + ["export", str(backup)],                                   # 1. save the previous policy
        nf + ["firewall", "delete", "rule", f"name={RULE_OUT}"],       # idempotent
        nf + ["firewall", "delete", "rule", f"name={RULE_IN}"],
        nf + ["firewall", "add", "rule", f"name={RULE_OUT}", "dir=out", "action=allow",
              "protocol=TCP", f"remoteip={engine_ip}", f"remoteport={port}"],
        nf + ["firewall", "add", "rule", f"name={RULE_IN}", "dir=in", "action=allow",
              "protocol=TCP", f"remoteip={engine_ip}", f"remoteport={port}"],
        nf + ["set", "allprofiles", "firewallpolicy", "blockinbound,blockoutbound"],  # last: allow rules exist first
    ]


def build_release_commands(backup: Path, have_backup: bool) -> list[list[str]]:
    nf = ["netsh", "advfirewall"]
    cmds = [nf + ["firewall", "delete", "rule", f"name={RULE_OUT}"],
            nf + ["firewall", "delete", "rule", f"name={RULE_IN}"]]
    if have_backup:
        cmds.append(nf + ["import", str(backup)])
    else:  # Windows default policy
        cmds.append(nf + ["set", "allprofiles", "firewallpolicy", "blockinbound,allowoutbound"])
    return cmds


def isolate(engine_ip: str, engine_port: int, *, runner: Optional[Runner] = None,
            backup: Optional[Path] = None) -> list[list[str]]:
    run = runner or _real_runner
    backup = backup or backup_path()
    backup.parent.mkdir(parents=True, exist_ok=True)
    cmds = build_isolate_commands(engine_ip, engine_port, backup)
    for i, c in enumerate(cmds):
        if i == 0 and backup.exists():
            continue  # keep the FIRST saved policy: a second isolate must not overwrite it with the blocked one
        r = run(c)
        if r.returncode != 0 and "delete rule" not in " ".join(c):
            _best_effort_release(run, backup)
            raise RuntimeError(f"netsh failed on {' '.join(c[:4])}: {(r.stdout or r.stderr).strip()[:200]}")
    return cmds


def _best_effort_release(run: Runner, backup: Path) -> None:
    for c in build_release_commands(backup, backup.exists()):
        try:
            run(c)
        except Exception:
            pass


def release_isolation(*, runner: Optional[Runner] = None, backup: Optional[Path] = None) -> bool:
    run = runner or _real_runner
    backup = backup or backup_path()
    have = backup.exists()
    for c in build_release_commands(backup, have):
        r = run(c)
        if r.returncode != 0 and "delete rule" not in " ".join(c):
            raise RuntimeError(f"netsh failed: {(r.stdout or r.stderr).strip()[:200]}")
    if have:
        backup.unlink()
    return True