"""Owner: A. OS-independent wrapper: isolate the host except the engine, and release it.

Linux: nftables table `ransomguard`. Windows: netsh advfirewall.
Always reversible. Safety nets (so you cannot lock yourself out while testing):
  * refuses when the engine address is loopback or cannot be resolved. Use an IP in engine.url
    on the VM: isolation also blocks DNS, so the agent could not resolve a host name any more,
  * auto-release timer (config response.isolation_auto_release_seconds_in_tests, 30 s by
    default; set env RG_ISOLATION_AUTO_RELEASE=0 for a real demo without the timer). Linux only.
    When it fires, nothing tells the engine: the dashboard still shows the host as isolated,
  * two allow lists of "ip:port" entries that stay open while isolated (config response.*):
      isolation_admin_allow  INBOUND:  that peer may connect to this host's port (SSH into the VM)
      isolation_allow_out    OUTBOUND: this host may connect to that peer's port (the SMB share)
"""
from __future__ import annotations

import ipaddress
import os
import socket
import sys
from typing import Optional
from urllib.parse import urlparse

from response.safety import ActionRefused, response_cfg

DEFAULT_AUTO_RELEASE = 30


def engine_endpoint(cfg: dict) -> tuple[str, int]:
    """(ip, port) of the engine from config engine.url. Resolved NOW, before any blocking."""
    u = urlparse(cfg["engine"]["url"])
    host = u.hostname
    if not host:
        raise ActionRefused("engine.url has no host")
    port = u.port or (443 if u.scheme == "https" else 80)
    try:
        ip = str(ipaddress.ip_address(host))
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError as e:
            raise ActionRefused(f"cannot resolve engine host {host!r}: {e}") from None
        v4 = [i[4][0] for i in infos if i[0] == socket.AF_INET]
        ip = (v4 or [infos[0][4][0]])[0]
    if ipaddress.ip_address(ip).is_loopback:
        raise ActionRefused("engine address is loopback: isolating would cut every other connection "
                            "and protect nothing. Set engine.url to the server IP.")
    return ip, port


def auto_release_seconds(cfg: Optional[dict]) -> int:
    env = os.environ.get("RG_ISOLATION_AUTO_RELEASE")
    if env is not None and env.strip() != "":
        return max(0, int(env))
    return int(response_cfg(cfg).get("isolation_auto_release_seconds_in_tests", DEFAULT_AUTO_RELEASE))


def parse_endpoint(entry: str) -> tuple[str, int]:
    """"ip:port" or "[ipv6]:port" -> (ip, port). Raises ValueError on anything else."""
    host, sep, port = str(entry).strip().rpartition(":")
    if not sep or not host:
        raise ValueError(f"bad allow-list entry {entry!r}: expected ip:port")
    ip = str(ipaddress.ip_address(host.strip("[]")))
    p = int(port)
    if not 0 < p < 65536:
        raise ValueError(f"bad port in allow-list entry {entry!r}")
    return ip, p


def allow_lists(cfg: Optional[dict]) -> tuple[list[str], list[str]]:
    """(isolation_admin_allow, isolation_allow_out) from the config, each entry validated."""
    r = response_cfg(cfg)
    admin = [str(e) for e in (r.get("isolation_admin_allow") or [])]
    out = [str(e) for e in (r.get("isolation_allow_out") or [])]
    for e in admin + out:
        parse_endpoint(e)
    return admin, out


def isolation_enabled(cfg: Optional[dict]) -> bool:
    """OFF unless you turn it on: RG_ENABLE_ISOLATION=1 (VM only) or response.isolation_enabled: true."""
    env = os.environ.get("RG_ENABLE_ISOLATION")
    if env is not None and env.strip() != "":
        return env.strip().lower() in ("1", "true", "yes")
    return bool(response_cfg(cfg).get("isolation_enabled", False))


def _backend():
    if sys.platform.startswith("win"):
        from response import actions_windows as b
    else:
        from response import actions_linux as b
    return b


def isolate(engine_ip: str, engine_port: int, *, backend=None, **kw) -> list:
    b = backend or _backend()
    return b.isolate(engine_ip, engine_port, **kw)


def release_isolation(*, backend=None, **kw) -> bool:
    b = backend or _backend()
    return b.release_isolation(**kw)