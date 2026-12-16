"""Owner: C. Zeek logs -> NetFeatures (contract C3), one per (host_ip, 10 s window).

Input events are the parsed JSON lines of Zeek's conn.log, dns.log and smb_files.log, each
tagged with a "_log" key ("conn" | "dns" | "smb_files") by netsensor.tailer.

Assumptions about Zeek's JSON fields (check them on day 1 with real traffic, see
netsensor/README.md): ts (epoch seconds), id.orig_h (the client = the monitored host),
id.resp_h, and for smb_files: action (SMB::FILE_WRITE / FILE_RENAME / FILE_DELETE), name,
size; for dns: rcode_name.

Definitions:
  smb_write_ops / smb_rename_ops / smb_delete_ops : count of those SMB actions by the host
  smb_distinct_files : distinct file names touched by a write, rename or delete
  smb_bytes          : sum of `size` over the write actions
  dns_queries        : DNS rows from the host
  dns_nxdomain_ratio : NXDOMAIN rows / rows that have a response code (0 if none)
  new_dst_ips        : destination IPs in conn.log never seen before for this host
"""
import json
import math
from typing import Iterable, Optional

from common.schemas import NetFeatures
from common.timeutil import WINDOW_SECONDS

WRITE = "SMB::FILE_WRITE"
RENAME = "SMB::FILE_RENAME"
DELETE = "SMB::FILE_DELETE"
COUNT_FIELDS = ("smb_write_ops", "smb_rename_ops", "smb_delete_ops", "smb_distinct_files",
                "smb_bytes", "dns_queries", "new_dst_ips")


def parse_lines(lines: Iterable[str], log_name: str) -> list[dict]:
    """Parse Zeek JSON lines; skip blanks, comments and malformed lines."""
    out = []
    for line in lines:
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        try:
            ev = json.loads(line)
            if not isinstance(ev, dict):
                continue
            timestamp = float(ev["ts"])
            if not math.isfinite(timestamp):
                continue
            ev["ts"] = timestamp
        except (ValueError, KeyError, TypeError, OverflowError):
            continue
        ev["_log"] = log_name
        out.append(ev)
    return out


def build_window(events: list[dict], host_ip: str, window_start: float,
                 seen_dst: Optional[set] = None, size: int = WINDOW_SECONDS) -> NetFeatures:
    """Aggregate the events of one host in [window_start, window_start + size).
    `seen_dst` is the host's set of known destination IPs; it is updated in place."""
    end = window_start + size
    seen_dst = set() if seen_dst is None else seen_dst
    writes = renames = deletes = nbytes = 0
    files: set[str] = set()
    dns_rows = dns_answered = dns_nx = 0
    new_dst = 0

    for e in sorted(events, key=lambda x: x["ts"]):
        try:
            ts = float(e["ts"])
        except (KeyError, TypeError, ValueError, OverflowError):
            continue
        if not math.isfinite(ts) or not (window_start <= ts < end) or e.get("id.orig_h") != host_ip:
            continue
        log = e.get("_log")
        if log == "smb_files":
            action = e.get("action")
            if action == WRITE:
                writes += 1
                try:
                    nbytes += max(0, int(e.get("size") or 0))
                except (TypeError, ValueError, OverflowError):
                    pass
            elif action == RENAME:
                renames += 1
            elif action == DELETE:
                deletes += 1
            if action in (WRITE, RENAME, DELETE):
                name = e.get("name") or e.get("path")
                if name:
                    files.add(str(name))
        elif log == "dns":
            dns_rows += 1
            rcode = e.get("rcode_name")
            if rcode:
                dns_answered += 1
                dns_nx += rcode == "NXDOMAIN"
        elif log == "conn":
            dst = e.get("id.resp_h")
            if dst and dst not in seen_dst:
                seen_dst.add(dst)
                new_dst += 1

    return NetFeatures(
        host_ip=host_ip, window_start=window_start, window_end=end,
        smb_write_ops=writes, smb_rename_ops=renames, smb_delete_ops=deletes,
        smb_distinct_files=len(files), smb_bytes=nbytes, dns_queries=dns_rows,
        dns_nxdomain_ratio=(dns_nx / dns_answered) if dns_answered else 0.0,
        new_dst_ips=new_dst)


def has_activity(nf: NetFeatures) -> bool:
    return any(getattr(nf, f) for f in COUNT_FIELDS)
