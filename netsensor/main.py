"""Owner: C. Network sensor entry point (run as: python -m netsensor.main).

Every second: read new Zeek events, group them by 10 s window, and once a window is old
enough (its end + grace seconds, because Zeek writes its logs with a small delay) build one
NetFeatures per monitored host and POST it to the engine. Windows with no activity are not
sent. Posts that fail are retried on the next loop.
"""
import logging
import time
from collections import defaultdict, deque

import requests

from common.config import load_config
from common.schemas import NetFeatures
from common.timeutil import WINDOW_SECONDS, now_utc, window_start
from netsensor.net_features import build_window, has_activity
from netsensor.tailer import LogTailer

log = logging.getLogger("ransomguard.netsensor")
MAX_RETRY_QUEUE = 500


def ready_windows(buffer: dict, now: float, grace: float, size: int = WINDOW_SECONDS) -> list[float]:
    """Window starts that are complete: start + size + grace <= now (oldest first)."""
    return sorted(ws for ws in buffer if ws + size + grace <= now)


def monitored_ips(cfg: dict) -> list[str]:
    return [ip for h in cfg.get("hosts", {}).values() for ip in h.get("ips", [])]


def post(cfg: dict, nf: NetFeatures) -> bool:
    try:
        r = requests.post(f"{cfg['engine']['url']}/v1/net-features", data=nf.model_dump_json(),
                          headers={"X-RG-Token": cfg["engine"]["token"],
                                   "Content-Type": "application/json"}, timeout=3)
        return r.status_code == 200
    except requests.RequestException as exc:
        log.warning("engine unreachable: %s", exc)
        return False


def run(cfg: dict, tailer: LogTailer = None, loops: int = 0) -> None:
    ncfg = cfg.get("netsensor", {})
    grace = float(ncfg.get("grace_seconds", 5))
    tailer = tailer or LogTailer(ncfg.get("zeek_log_dir", "netsensor/logs"))
    ips = monitored_ips(cfg)
    seen_dst: dict[str, set] = defaultdict(set)
    buffer: dict[float, list[dict]] = defaultdict(list)
    retry: deque = deque(maxlen=MAX_RETRY_QUEUE)
    last_sent = 0.0
    n = 0
    while True:
        now = now_utc()
        for ev in tailer.read_new():
            ws = window_start(ev["ts"])
            if ws <= last_sent:
                log.warning("late Zeek event dropped (window %s already submitted); increase grace_seconds if recurring", ws)
                continue
            buffer[ws].append(ev)
        for ws in ready_windows(buffer, now, grace):
            for ip in ips:
                nf = build_window(buffer[ws], ip, ws, seen_dst[ip])
                if has_activity(nf):
                    if len(retry) == retry.maxlen:
                        log.error("network feature retry queue full; retaining older unsent windows and dropping window %s for %s", ws, ip)
                        continue
                    retry.append(nf)
            del buffer[ws]
            last_sent = max(last_sent, ws)
        for _ in range(len(retry)):
            nf = retry.popleft()
            if not post(cfg, nf):
                retry.appendleft(nf)
                break
        n += 1
        if loops and n >= loops:
            return
        time.sleep(1)


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(name)s %(message)s")
    run(load_config())


if __name__ == "__main__":
    main()
