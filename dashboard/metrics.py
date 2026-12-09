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
