"""Owner: A. Process control and isolation on Windows (psutil + netsh advfirewall).

Same function names as actions_linux.py. Safety checks are done by executor.py.

Isolation: save the current policy (netsh export, which also keeps each profile's on/off state),
turn the firewall ON (a block policy does nothing while it is off), add allow rules for the
engine and the two allow lists, then block in and out. Release imports the saved policy.
  * With no inbound admin entries the inbound policy is `blockinboundalways`, which also ignores
    the allow rules that already exist (RDP, file sharing...). With admin entries it has to be
    `blockinbound`, so those existing inbound allow rules stay active: say so in the report.
  * Existing OUTBOUND allow rules stay active either way (mostly Windows services).
  * No auto-release timer on Windows (SUPPORTS_AUTO_RELEASE = False).

UNVERIFIED: written without a Windows machine. Only the command text is tested
(tests/unit/test_actions_windows.py). Test it with isolation DISABLED unless you have a VM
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
from response.isolate import parse_endpoint

RULE_OUT = "RansomGuard-allow-engine-out"
RULE_IN = "RansomGuard-allow-engine-in"
RULE_ADMIN = "RansomGuard-admin-in"
RULE_ALLOW_OUT = "RansomGuard-allow-out"
OUR_RULES = (RULE_OUT, RULE_IN, RULE_ADMIN, RULE_ALLOW_OUT)
SUPPORTS_AUTO_RELEASE = False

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


def _delete_ours() -> list[list[str]]:
    return [["netsh", "advfirewall", "firewall", "delete", "rule", f"name={n}"] for n in OUR_RULES]


def build_isolate_commands(engine_ip: str, engine_port: int, backup: Path,
                           admin_allow: Optional[list[str]] = None,
                           allow_out: Optional[list[str]] = None) -> list[list[str]]:
    ipaddress.ip_address(engine_ip)
    port = str(int(engine_port))
    nf = ["netsh", "advfirewall"]
    add = nf + ["firewall", "add", "rule"]
    cmds = [nf + ["export", str(backup)]]                               # 1. save the previous policy
    cmds += _delete_ours()                                              # idempotent
    cmds += [add + [f"name={RULE_OUT}", "dir=out", "action=allow", "protocol=TCP",
                    f"remoteip={engine_ip}", f"remoteport={port}"],
             add + [f"name={RULE_IN}", "dir=in", "action=allow", "protocol=TCP",
                    f"remoteip={engine_ip}", f"remoteport={port}"]]
    for entry in admin_allow or []:                                     # peer -> this host's port
        ip, p = parse_endpoint(entry)
        cmds.append(add + [f"name={RULE_ADMIN}", "dir=in", "action=allow", "protocol=TCP",
                           f"remoteip={ip}", f"localport={p}"])
    for entry in allow_out or []:                                       # this host -> peer's port
        ip, p = parse_endpoint(entry)
        cmds.append(add + [f"name={RULE_ALLOW_OUT}", "dir=out", "action=allow", "protocol=TCP",
                           f"remoteip={ip}", f"remoteport={p}"])
    inbound = "blockinbound" if admin_allow else "blockinboundalways"
    cmds.append(nf + ["set", "allprofiles", "state", "on"])            # a block policy needs the firewall ON
    cmds.append(nf + ["set", "allprofiles", "firewallpolicy", f"{inbound},blockoutbound"])  # last
    return cmds


def build_release_commands(backup: Path, have_backup: bool) -> list[list[str]]:
    nf = ["netsh", "advfirewall"]
    cmds = _delete_ours()
    if have_backup:
        cmds.append(nf + ["import", str(backup)])                       # also restores on/off state
    else:  # Windows default policy
        cmds.append(nf + ["set", "allprofiles", "firewallpolicy", "blockinbound,allowoutbound"])
    return cmds


def _is_delete(cmd: list[str]) -> bool:
    return "delete rule" in " ".join(cmd)


def isolate(engine_ip: str, engine_port: int, *, admin_allow: Optional[list[str]] = None,
            allow_out: Optional[list[str]] = None, auto_release_seconds: int = 0,
            runner: Optional[Runner] = None, backup: Optional[Path] = None) -> list[list[str]]:
    """auto_release_seconds is accepted for the common interface but not supported here."""
    run = runner or _real_runner
    backup = backup or backup_path()
    backup.parent.mkdir(parents=True, exist_ok=True)
    cmds = build_isolate_commands(engine_ip, engine_port, backup, admin_allow, allow_out)
    for i, c in enumerate(cmds):
        if i == 0 and backup.exists():
            continue  # keep the FIRST saved policy: a second isolate must not overwrite it with the blocked one
        r = run(c)
        if r.returncode != 0 and not _is_delete(c):
            _best_effort_release(run, backup)
            raise RuntimeError(f"netsh failed on {' '.join(c[:4])}: {(r.stdout or r.stderr).strip()[:200]}")
    return cmds


def _best_effort_release(run: Runner, backup: Path) -> None:
    for c in build_release_commands(backup, backup.exists()):
        try:
            run(c)
        except Exception:
            pass


def release_isolation(*, runner: Optional[Runner] = None, backup: Optional[Path] = None, **_ignored) -> bool:
    run = runner or _real_runner
    backup = backup or backup_path()
    have = backup.exists()
    for c in build_release_commands(backup, have):
        r = run(c)
        if r.returncode != 0 and not _is_delete(c):
            raise RuntimeError(f"netsh failed: {(r.stdout or r.stderr).strip()[:200]}")
    if have:
        backup.unlink()
    return True
