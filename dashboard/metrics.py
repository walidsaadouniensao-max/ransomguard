"""Owner: C. Pure helpers for the dashboard pages (unit-tested, no Streamlit)."""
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
                    "open_alerts": h.get("open_alerts") or 0, "clock_offset": offset,
                    # how long ago the engine got the last window (what the page shows)
                    "received_age": None if received is None else max(0.0, now - received)})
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


def format_span(seconds: Optional[float]) -> str:
    """A duration in words: '40 s', '3 min', '2 h', '5 days'."""
    if seconds is None:
        return "-"
    if seconds < 90:
        return f"{seconds:.0f} s"
    if seconds < 5400:
        return f"{seconds / 60:.0f} min"
    if seconds < 172800:
        return f"{seconds / 3600:.0f} h"
    return f"{seconds / 86400:.0f} days"


# ---------- "what tripped": one row per rule ----------
# The engine explains an alert with reasons such as "ext_changes>=20 (got 48)",
# "net: smb_rename_ops>=20 (got 34)" and "ml_score 0.83" (engine/rules.py, pipeline.py).
SIGNALS = (  # rule field, tile legend, unit for the value
    ("canary_hits", "Canary file touched", "hit"),
    ("ransom_note_seen", "Ransom note", ""),
    ("ext_changes", "Extensions changed", "files"),
    ("high_entropy_writes", "Encrypted-looking writes", "writes"),
    ("files_modified", "Mass file changes", "files"),
    ("smb_rename_ops", "Share renames", "renames"),
    ("smb_write_ops", "Share writes", "writes"),
    ("smb_distinct_files", "Share files touched", "files"),
    ("dns_nxdomain_ratio", "Failed DNS lookups", ""),
    ("ml_score", "Model anomaly", ""),
)
ML_TRIP = 0.5  # pipeline.py adds "ml_score x" to the reasons when the model scores >= 0.5


def parse_reason(reason: str) -> tuple[Optional[str], Optional[float]]:
    """'net: ext_changes>=20 (got 48)' -> ('ext_changes', 48.0), 'ml_score 0.93' -> ('ml_score', 0.93),
    any other text -> (None, None)."""
    r = reason[5:] if reason.startswith("net: ") else reason
    head, sep, tail = r.partition(" (got ")
    try:
        if sep and ">=" in head:
            return head.split(">=")[0].strip(), float(tail.rstrip(")"))
        if r.startswith("ml_score "):
            return "ml_score", float(r.split()[1])
    except (IndexError, ValueError):
        pass
    return None, None


def _signal_text(key: str, unit: str, value: Optional[float], limit: Optional[float]) -> str:
    def fmt(v: float) -> str:
        if key == "dns_nxdomain_ratio":
            return f"{v:.0%}"
        if key == "ml_score":
            return f"{v:.2f}"
        return f"{v:g}"

    if value is None:
        if key == "canary_hits":
            return "Trips on any touch"
        if key == "ransom_note_seen":
            return "Trips on any note"
        return "" if limit is None else f"Trips at {fmt(limit)}{' ' + unit if unit else ''}"
    if key == "canary_hits":
        return f"{value:g} hit{'s' if value != 1 else ''}"
    if key == "ransom_note_seen":
        return "Note written"
    if key == "dns_nxdomain_ratio":
        shown = f"{fmt(value)} failed"
    elif key == "ml_score":
        shown = f"Score {fmt(value)}"
    else:
        shown = f"{fmt(value)} {unit}".strip()
    return shown if limit is None else f"{shown}, trips at {fmt(limit)}"


def signals_from_reasons(reasons: list[str], rules: Optional[dict] = None,
                         ml_state: Optional[str] = None) -> tuple[list[dict], list[str]]:
    """Tiles for the "what tripped" panel and the reasons that are not a rule (notes).

    Each tile: key, legend, lit (the rule fired), value (highest seen), limit (from config
    `rules`), off (the model tile when no model is loaded), text. `ml_state` is the engine's
    ml status (on / stub / off / error)."""
    limits = {**((rules or {}).get("host") or {}), **((rules or {}).get("net") or {})}
    known = {key for key, _, _ in SIGNALS}
    seen: dict[str, float] = {}
    notes: list[str] = []
    for r in reasons or []:
        key, value = parse_reason(r)
        if key in known:
            seen[key] = max(value, seen.get(key, value))
        else:
            notes.append(r)
    tiles = []
    for key, legend, unit in SIGNALS:
        limit = ML_TRIP if key == "ml_score" else (limits.get(key) or {}).get("min")
        value = seen.get(key)
        off = key == "ml_score" and value is None and ml_state not in (None, "on")
        text = ("No trained model" if ml_state == "stub" else "Model not loaded") if off \
            else _signal_text(key, unit, value, limit)
        tiles.append({"key": key, "legend": legend, "lit": value is not None, "value": value,
                      "limit": limit, "off": off, "text": text})
    return tiles, notes


# ---------- the response ladder ----------
LADDER = ("suspend", "kill", "quarantine", "isolate")          # engine/policy.py LADDER
STEP_NAMES = {"suspend": "Suspend", "kill": "Kill", "quarantine": "Quarantine", "isolate": "Isolate"}
STEP_FROM = {"suspend": "MEDIUM", "kill": "HIGH", "quarantine": "HIGH", "isolate": "CRITICAL"}
LEVEL_RANK = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3}
UNDO_TYPE = {"suspend": "resume", "quarantine": "release_quarantine", "isolate": "release_isolation"}
UNDONE_TEXT = {"suspend": "Resumed later", "quarantine": "Released later", "isolate": "Network restored later"}
ACTIVE = ("open", "contained", "confirmed")


def _succeeded(a: dict) -> bool:
    return a.get("status") == "done" and (a.get("result") or {}).get("ok", True) is not False


def ladder_steps(level: Optional[str], actions: list[dict], t0: Optional[float] = None,
                 has_target: bool = True, alert_status: str = "open") -> list[dict]:
    """Where each containment step of an alert stands, for the response panel.

    `actions` are the rows of /v1/alerts/{id}/actions in queue order, t0 is the first
    suspicious sign (step times are counted from it). With level None (no alert) each
    step says from which level it runs.
    state: done | undone | failed | sent | queued | cancelled | waiting | blocked |
           no_target | not_needed | not_run | ready"""
    rank = LEVEL_RANK.get(level or "", 0)
    active = alert_status in ACTIVE
    steps, process_failed = [], False
    for step in LADDER:
        name, from_level = STEP_NAMES[step], STEP_FROM[step].capitalize()
        rows = [(i, a) for i, a in enumerate(actions) if a["action"]["type"] == step]
        sent = [(i, a) for i, a in rows if a["status"] != "cancelled"]
        at, detail = None, ""
        if level is None:
            state, text = "ready", ("Runs at Critical" if step == "isolate" else f"Runs from {from_level}")
        elif sent:
            i, a = sent[-1]
            res = a.get("result") or {}
            if res.get("finished_at") is not None and t0 is not None:
                at = max(0.0, res["finished_at"] - t0)
            if _succeeded(a):
                undone = any(j > i and u["action"]["type"] == UNDO_TYPE.get(step) and _succeeded(u)
                             for j, u in enumerate(actions))
                state = "undone" if undone else "done"
                text = UNDONE_TEXT[step] if undone else ("Done" if at is None else f"Done at +{at:.1f} s")
            elif a["status"] in ("done", "failed"):
                state, detail = "failed", str(res.get("detail") or "")
                text = f"Failed: {detail}" if detail else "Failed"
            elif a["status"] == "delivered":
                state, text = "sent", "Sent, no answer yet"
            else:
                state, text = "queued", "Queued for the agent"
        elif rows:
            state, text = "cancelled", "Cancelled before it was sent"
        elif rank < LEVEL_RANK[STEP_FROM[step]]:
            state = "not_needed"
            text = "Only at Critical" if step == "isolate" else f"Only from {from_level}"
        elif step != "isolate" and not has_target:
            state, text = "no_target", "No process to act on"
        elif step != "isolate" and process_failed:
            state, text = "blocked", "Not run: a step above failed"
        elif not active:
            state, text = "not_run", "Not run"
        else:
            state, text = "waiting", "Next, after the step above"
        if step != "isolate" and state == "failed":
            process_failed = True
        steps.append({"step": step, "name": name, "state": state, "text": text, "at": at, "detail": detail})
    return steps


# ---------- attack timeline lanes ----------
LANES = ("Signs", "Engine", "Response", "Analyst")


def event_mark(ev: dict) -> tuple[str, str]:
    """(lane, what) of a timeline event, for the timeline chart."""
    kind, d = ev["kind"], ev.get("data") or {}
    if kind == "canary_hit":
        return "Signs", "Canary touched"
    if kind in ("burst", "rule_fired", "ml_anomaly"):
        return ("Engine", "Model warning") if d.get("warning") else ("Signs", "Sign")
    if kind == "alert_raised":
        return "Engine", "Alert raised"
    if kind == "action_requested":
        return "Response", "Step sent"
    if kind == "action_done":
        return "Response", "Step done" if d.get("ok") else "Step failed"
    if kind in ("verdict", "released"):
        return "Analyst", "Verdict" if kind == "verdict" else "Release requested"
    return "Engine", kind


ANALYST_KINDS = ("verdict", "released")


def split_timeline(rel: list[dict], gap: float = 30.0) -> tuple[list[dict], list[dict]]:
    """(events to chart, later events). When the analyst acted long after the automatic
    response (more than `gap` seconds later), those later events would squash the attack
    into the left edge of the chart: they are returned apart, to be listed instead."""
    first = next((i for i, e in enumerate(rel) if e["kind"] in ANALYST_KINDS), None)
    if not first or rel[first]["t"] - rel[first - 1]["t"] <= gap:
        return rel, []
    return rel[:first], rel[first:]
