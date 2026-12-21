"""Owner: C. Pure helpers for the attack-timeline page (unit-tested, no Streamlit)."""
from typing import Optional

SUSPICIOUS = {"burst", "canary_hit", "rule_fired", "ml_anomaly"}


def _is_suspicious(ev: dict) -> bool:
    return ev["kind"] in SUSPICIOUS and not (ev.get("data") or {}).get("warning")


def timeline_metrics(events: list[dict]) -> dict:
    """Time to detect = first suspicious sign -> alert raised.
    Time to contain = first suspicious sign -> first successful kill (or suspend if no kill yet)."""
    events = sorted(events, key=lambda e: e["ts"])
    first = next((e["ts"] for e in events if _is_suspicious(e)), None)
    raised = next((e["ts"] for e in events if e["kind"] == "alert_raised"), None)

    def done(action_type: str) -> Optional[float]:
        for e in events:
            d = e.get("data") or {}
            if e["kind"] == "action_done" and d.get("ok") and d.get("action_type") == action_type:
                return e["ts"]
        return None

    kill, suspend = done("kill"), done("suspend")
    contain_ts, contain_by = (kill, "kill") if kill is not None else (suspend, "suspend")
    return {
        "first_suspicious": first,
        "alert_raised": raised,
        "contained_at": contain_ts,
        "contained_by": contain_by if contain_ts is not None else None,
        "time_to_detect": None if first is None or raised is None else max(0.0, raised - first),
        "time_to_contain": None if first is None or contain_ts is None else max(0.0, contain_ts - first),
    }


def relative_times(events: list[dict]) -> list[dict]:
    """Add `t` = seconds since the first event, events sorted by time."""
    events = sorted(events, key=lambda e: e["ts"])
    if not events:
        return []
    t0 = events[0]["ts"]
    return [{**e, "t": round(e["ts"] - t0, 2)} for e in events]


# ---------- host status for the overview page ----------
# The engine's host "state" (OK / alert / contained / isolated) only looks at alerts and
# actions. It says nothing about whether the agent is still running: a host that sent one
# window an hour ago and then stopped stays "OK" forever. The agent posts one window every
# `windows.seconds` (also when idle), so the time of the last window tells us if it is alive.
STALE_WINDOWS = 3     # missed windows before the agent counts as offline
FLUSH_GRACE = 2.0     # the agent sends a window 2 s after it ends (agent/main.py)
CLOCK_WARN = 10.0     # warn when the VM clock seems this many seconds off


def agent_status(last_seen: Optional[float], now: float, window_seconds: float = 10.0) -> tuple[str, Optional[float]]:
    """('online' | 'offline' | 'never', seconds since the last window started).

    last_seen is the start of the newest window, so a live agent is normally
    window_seconds + a few seconds behind. Clock skew can make it negative: counted as 0."""
    if last_seen is None:
        return "never", None
    age = max(0.0, now - last_seen)
    return ("online" if age <= window_seconds * (STALE_WINDOWS + 1) else "offline"), age


def host_rows(hosts: list[dict], configured: dict, now: float, window_seconds: float = 10.0) -> list[dict]:
    """Merge the engine's hosts with the hosts in config (C4), add agent liveness and
    the status to display. A host that is not reporting never shows as OK.

    `last_received` (engine clock, when the engine knows it) is preferred over `last_seen`
    (window start, VM clock), so a wrong VM clock does not make a live agent look offline.
    clock_offset = how far the VM clock seems ahead (+) or behind (-) the engine's."""
    by_id = {h["host_id"]: dict(h) for h in hosts}
    for host_id in configured or {}:
        by_id.setdefault(host_id, {"host_id": host_id, "last_seen": None, "state": None, "open_alerts": 0})
    out = []
    for host_id in sorted(by_id):
        h = by_id[host_id]
        received, last_seen = h.get("last_received"), h.get("last_seen")
        seen = received - window_seconds - FLUSH_GRACE if received is not None else last_seen
        agent, age = agent_status(seen, now, window_seconds)
        offset = None if received is None or last_seen is None else round(last_seen - seen, 1)
        state = h.get("state")
        if state in ("isolated", "contained", "alert"):
            status = state.upper()           # keep containment visible even if the agent is gone
        elif agent == "online":
            status = "OK"
        elif agent == "never":
            status = "NO DATA"
        else:
            status = "AGENT OFFLINE"
        ips = ((configured or {}).get(host_id) or {}).get("ips") or []
        out.append({**h, "agent": agent, "age": age, "status": status, "ips": ips,
                    "open_alerts": h.get("open_alerts") or 0, "clock_offset": offset})
    return out


def clock_note(offset: Optional[float]) -> Optional[str]:
    if offset is None or abs(offset) < CLOCK_WARN:
        return None
    return f"VM clock about {abs(offset):.0f} s {'ahead of' if offset > 0 else 'behind'} the engine"


def format_age(age: Optional[float]) -> str:
    if age is None:
        return "never"
    if age < 90:
        return f"{age:.0f} s ago"
    if age < 5400:
        return f"{age / 60:.0f} min ago"
    if age < 172800:
        return f"{age / 3600:.0f} h ago"
    return f"{age / 86400:.0f} days ago"
