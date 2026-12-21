"""Owner: C. RansomGuard dashboard (Streamlit). Run from the repository root:
    python -m streamlit run dashboard/app.py

Pages (tabs in the top bar):
  Overview  the current incident (how bad, time to detect and to contain, the response
            steps), what tripped, the hosts and the open alerts, the risk over time.
  Alerts    every alert. For one alert: the same banner, what tripped, the analyst
            buttons (confirm, false positive, release) and the allowlist.
  Timeline  one alert's attack timeline: signs, alert, response steps, analyst.
  Evidence  the response steps of an alert and the evidence files.
Each page refreshes itself every 2 s.

Host status: the engine's state only reflects alerts and actions, so the dashboard also
checks when the agent last sent a window (dashboard.metrics.host_rows). A host whose
agent stopped reporting shows "No signal", never "Clear".

Look and colours: dashboard/ui.py. Theme and font: .streamlit/config.toml, dashboard/static.
"""
import hashlib
import re
import time
from datetime import datetime
from pathlib import Path
from typing import Optional
from urllib.parse import urlsplit

import altair as alt
import pandas as pd
import requests
import streamlit as st

from common.config import load_config
from dashboard import ui
from dashboard.client import Api
from dashboard.metrics import (ACTIVE, LANES, clock_note, event_mark, format_age, format_span,
                               host_rows, ladder_steps, relative_times, signals_from_reasons, split_timeline,
                               timeline_metrics)

st.set_page_config(page_title="RansomGuard", page_icon=":material/shield:", layout="wide")
_version = re.match(r"(\d+)\.(\d+)", st.__version__)
if _version and (int(_version[1]), int(_version[2])) < (1, 66):
    st.error(f"This dashboard needs Streamlit 1.66 or newer and this PC has {st.__version__}. "
             "Update it with: pip install -U streamlit")
    st.stop()
CFG = load_config()
api = Api()
REPO_ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_ROOT = (REPO_ROOT / CFG.get("response", {}).get("quarantine_dir", "quarantine")).resolve()
WINDOW_SECONDS = float(CFG.get("windows", {}).get("seconds", 10))
THR_MEDIUM = float(CFG.get("fusion", {}).get("medium", 0.4))
THR_HIGH = float(CFG.get("fusion", {}).get("high", 0.7))
RULES = CFG.get("rules", {})
REFRESH = 2
PAGES = ("Overview", "Alerts", "Timeline", "Evidence")
OPEN_LISTED = 5        # open alerts listed on the Overview

# chart colours, the same as the CSS in dashboard/ui.py
PANEL, LINE, GRID, INK, DIM, MUTE = "#1a1d23", "#2c303a", "#262a33", "#e7e9ee", "#a3aab7", "#8b93a1"
VIOLET, VIOLET_LINE, OK, WARN, ALARM, HELD = "#8b9cff", "#a5b1ff", "#34d399", "#fbbf24", "#f87171", "#60a5fa"
FONT = "IBM Plex Sans"

ML_NOTES = {"stub": "No trained model: ml/model has only the stub meta.json.",
            "off": "The ML scorer could not be loaded (see the engine log).",
            "error": "ML scoring failed (see the engine log)."}
RULES_ONLY = "Model off: without a canary hit or network evidence, alerts stay at Medium (suspend only)."


def live(fn):
    """Re-run a part of the page every REFRESH seconds (needs a recent Streamlit; else static)."""
    frag = getattr(st, "fragment", None)
    return frag(run_every=REFRESH)(fn) if frag else fn


def html(markup: str) -> None:
    st.markdown(markup, unsafe_allow_html=True)


def explain_error(exc: Exception) -> str:
    if isinstance(exc, requests.ConnectionError):
        port = urlsplit(api.url).port or 8000
        return (f"Engine not reachable at {api.url}. Is uvicorn running and the firewall open "
                f"on port {port}?")
    if isinstance(exc, requests.Timeout):
        return f"Engine at {api.url} did not answer in time."
    if isinstance(exc, requests.HTTPError) and exc.response is not None and exc.response.status_code == 401:
        return ("The engine refused the dashboard's token. Start the dashboard with the engine's "
                "RG_ANALYST_TOKEN (or its RG_TOKEN when the engine has no analyst token).")
    return f"Engine not reachable or request failed: {exc}"


def engine_problem(exc: Exception) -> Optional[str]:
    """Headline when the engine as a whole cannot be used (down, slow, wrong token)."""
    if isinstance(exc, requests.ConnectionError):
        return "Engine unreachable"
    if isinstance(exc, requests.Timeout):
        return "Engine not answering"
    if isinstance(exc, requests.HTTPError) and exc.response is not None and exc.response.status_code == 401:
        return "Engine refused the dashboard"
    return None


def guarded(fn):
    def wrapper():
        try:
            fn()
        except Exception as exc:  # engine down, bad token, a request that failed
            problem = engine_problem(exc)
            if problem:
                with st.container(key="rg-banner-alarm"):
                    html(ui.state_banner("alarm", problem, explain_error(exc)))
            else:
                st.warning(explain_error(exc))
    wrapper.__name__ = fn.__name__
    return live(wrapper)


def probe() -> tuple[Optional[dict], Optional[Exception]]:
    """(engine status, None) or (None, error). {} for an older engine without /v1/status."""
    try:
        try:
            return api.status(), None
        except requests.HTTPError as exc:
            if exc.response is None or exc.response.status_code != 404:
                raise
            api.hosts()
            return {}, None
    except Exception as exc:
        return None, exc


def when(ts: Optional[float]) -> str:
    """Local time of this PC: '14:01:52' today, '20 Dec 14:01' before."""
    if ts is None:
        return "-"
    t = datetime.fromtimestamp(ts)
    return t.strftime("%H:%M:%S") if t.date() == datetime.now().date() else t.strftime("%d %b %H:%M")


def by_newest(alerts: list[dict]) -> list[dict]:
    return sorted(alerts, key=lambda a: a.get("window_start", 0), reverse=True)


def go_review(alert_id: str) -> None:
    st.session_state["_goto"] = ("Alerts", alert_id)
    st.rerun(scope="app")


# ---------- top bar ----------
@live
def top_chips() -> None:
    status, err = probe()
    items = [("ok", "Engine connected", api.url) if err is None
             else ("alarm", "Engine unreachable", explain_error(err))]
    ml = (status or {}).get("ml")
    if ml == "on":
        items.append(("ok", "Model loaded", "The ML model scores every window."))
    elif ml:
        items.append(("warn", "Model off, rules only", f"{ML_NOTES.get(ml, '')} {RULES_ONLY}"))
    items.append(("time", f"Updated {time.strftime('%H:%M:%S')}", f"Refreshes every {REFRESH} s"))
    html(ui.chips(items))


# ---------- the incident banner ----------
def alert_banner(alert: dict, review: bool = False) -> tuple[list[dict], list[dict]]:
    """Draw the banner of one alert; return its (events, actions). review: add the buttons
    of the Overview (open the alert on the Alerts page, confirm the attack)."""
    actions = api.actions(alert["alert_id"])
    events = api.timeline(alert["alert_id"])
    m = timeline_metrics(events)
    t0 = m["first_suspicious"] if m["first_suspicious"] is not None else alert.get("window_start")
    steps = ladder_steps(alert["level"], actions, t0, has_target=bool(alert.get("target")),
                         alert_status=alert["status"])
    opened = alert.get("window_start")
    ago = format_age(time.time() - opened) if opened is not None else "time unknown"
    with st.container(key=f"rg-banner-{ui.alert_tone(alert)}"):
        html(ui.alert_banner(alert, when(opened), ago, m, steps))
        if review:
            with st.container(horizontal=True, key="rg-actions"):
                if st.button("Review alert", key="review", type="primary"):
                    go_review(alert["alert_id"])
                if alert["status"] != "confirmed" and st.button("Confirm attack", key="ov_confirm"):
                    if api.verdict(alert["alert_id"], "confirmed").get("status") != "confirmed":
                        raise RuntimeError("Engine did not confirm the verdict")
                    st.toast("Attack confirmed. Containment and evidence are kept.")
    return events, actions


def state_banner(rows: list[dict]) -> None:
    """Banner when no alert is open: is every host watched?"""
    offline = [r for r in rows if r["status"] == "AGENT OFFLINE"]
    never = [r for r in rows if r["status"] == "NO DATA"]
    online = [r for r in rows if r["agent"] == "online"]
    if not rows:
        tone, head, sub = ("mute", "No host has reported yet",
                           "Start the agent on the victim VM: it shows up here after its first window.")
    elif offline:
        names = ", ".join(r["host_id"] for r in offline)
        longest = max((ui.since_last(r) or 0) for r in offline)
        tone, head = "warn", f"No signal from {names}"
        sub = (f"No window for {format_span(longest)}. Is the agent running? Until it reports again, "
               f"an attack on {'this host' if len(offline) == 1 else 'these hosts'} goes unseen.")
    elif not online:
        names = ", ".join(r["host_id"] for r in never)
        tone, head = "mute", f"Waiting for {names}"
        sub = "No window received yet. Start the agent on the VM: it reports every 10 s."
    else:
        newest = min(ui.since_last(r) or 0 for r in online)
        tone, head = "ok", "All hosts clear"
        sub = (f"{len(online)} host{'s' if len(online) != 1 else ''} reporting, no open alert. "
               f"Newest window {format_age(newest)}.")
    with st.container(key=f"rg-banner-{tone}"):
        html(ui.state_banner(tone, head, sub))


def tripped_panel(alert: Optional[dict], ml: Optional[str], key: str) -> None:
    tiles, extra = signals_from_reasons((alert or {}).get("reasons") or [], RULES, ml)
    lines = list(extra)
    if ml and ml != "on":
        lines.append(RULES_ONLY)
    if alert:
        title, note = "What tripped", f"peak value / limit, per {WINDOW_SECONDS:g} s window"
    else:
        title, note = "Detection rules", f"each trips when one {WINDOW_SECONDS:g} s window reaches its limit"
    with st.container(key=key):
        html(ui.head(title, note) + ui.signal_bars(tiles, has_alert=alert is not None)
             + ui.notes(lines))


# ---------- charts ----------
def chart_style(chart):
    return (chart.configure(background=PANEL, padding={"left": 2, "right": 10, "top": 8, "bottom": 2})
            .configure_view(stroke=None)
            .configure_axis(labelFont=FONT, labelFontSize=11, labelColor=MUTE, titleFont=FONT, titleFontSize=11,
                            titleColor=MUTE, titleFontWeight="normal", domainColor=LINE, tickColor=LINE,
                            gridColor=GRID)
            .configure_legend(labelFont=FONT, labelFontSize=12, labelColor=DIM, symbolStrokeWidth=2)
            .configure_text(font=FONT))


def clock_ticks(lo_ms: float, hi_ms: float, count: int = 6) -> list[float]:
    """Axis ticks on round minutes (1, 2, 5, 10, 15, 30 or 60 min apart), as epoch ms."""
    span = (hi_ms - lo_ms) / 60000.0
    step = next((s for s in (1, 2, 5, 10, 15, 30, 60, 120, 240) if span / s <= count), 480) * 60000.0
    first = -(-lo_ms // step) * step
    return [first + i * step for i in range(int((hi_ms - first) // step) + 1)]


def risk_chart(df: pd.DataFrame, now: float, name: str):
    """Risk of one host per window (a step per window) with the Medium and High levels."""
    d = df.sort_values("window_start")
    if "level" not in d:
        d = d.assign(level="-")
    end = d.tail(1).assign(window_start=lambda x: x["window_start"] + WINDOW_SECONDS)
    d = pd.concat([d, end], ignore_index=True).assign(
        t=lambda x: x["window_start"] * 1000.0,
        at=lambda x: x["window_start"].map(when),
        risk_txt=lambda x: x["risk"].map(lambda r: f"{r:.2f}"))
    lo = min(float(d["window_start"].min()), now - 300) * 1000.0
    hi = max(float(d["window_start"].max()), now) * 1000.0
    x = alt.X("t:Q", scale=alt.Scale(domain=[lo, hi], nice=False),
              axis=alt.Axis(title=None, grid=False, values=clock_ticks(lo, hi), labelPadding=6,
                            labelExpr="timeFormat(datum.value, '%H:%M')"))
    y = alt.Y("risk:Q", scale=alt.Scale(domain=[0, 1], nice=False),
              axis=alt.Axis(title=None, values=[0, 0.5, 1], format="~g", tickSize=0, domain=False,
                            labelPadding=8))
    base = alt.Chart(d)
    area = base.mark_area(interpolate="step-after", color=VIOLET, opacity=0.18).encode(x=x, y=y)
    line = base.mark_line(interpolate="step-after", color=VIOLET_LINE, strokeWidth=2,
                          strokeJoin="round").encode(x=x, y=y)
    thr = pd.DataFrame([{"y": THR_HIGH, "t": hi, "label": f"High {THR_HIGH:.2f}", "level": "High"},
                        {"y": THR_MEDIUM, "t": hi, "label": f"Medium {THR_MEDIUM:.2f}", "level": "Medium"}])
    level_color = alt.Color("level:N", scale=alt.Scale(domain=["High", "Medium"], range=[ALARM, WARN]), legend=None)
    rules = alt.Chart(thr).mark_rule(strokeDash=[6, 4], strokeWidth=1.2, opacity=0.8).encode(
        y="y:Q", color=level_color)
    rule_labels = alt.Chart(thr).mark_text(align="right", baseline="bottom", dx=-2, dy=-4, fontSize=11,
                                           color=DIM).encode(x="t:Q", y="y:Q", text="label:N")
    hover = alt.selection_point(name=f"hover_{hashlib.sha1(name.encode()).hexdigest()[:8]}", fields=["t"],
                                nearest=True, on="pointerover", empty=False, clear="pointerout")
    tooltip = [alt.Tooltip("at:N", title="Window"), alt.Tooltip("risk_txt:N", title="Risk"),
               alt.Tooltip("level:N", title="Level")]
    pts = base.transform_filter(alt.datum.t < hi)
    hit = pts.mark_point(size=400, opacity=0).encode(x=x, y=y, tooltip=tooltip).add_params(hover)
    cross = pts.mark_rule(color=DIM, strokeWidth=1).encode(
        x=x, opacity=alt.condition(hover, alt.value(0.5), alt.value(0)))
    dot = pts.mark_point(filled=True, size=70, color=VIOLET_LINE, stroke=PANEL, strokeWidth=2).encode(
        x=x, y=y, opacity=alt.condition(hover, alt.value(1), alt.value(0)))
    return chart_style(alt.layer(area, rules, rule_labels, line, cross, dot, hit).properties(height=170))


def risk_panel(scores: list[dict], now: float) -> None:
    with st.container(key="rg-panel-risk"):
        if not scores:
            html(ui.head("Risk over time")
                 + ui.empty("No window received yet. Start the agent on the VM: each 10 s window adds a step here."))
            return
        df = pd.DataFrame(scores)
        for i, host_id in enumerate(sorted(df["host_id"].unique())):
            rows = df[df["host_id"] == host_id]
            span = format_span(now - float(rows["window_start"].min()))
            html(ui.head("Risk over time" if i == 0 else "", f"{host_id}, last {span}", sub=i > 0))
            st.altair_chart(risk_chart(rows, now, host_id), width="stretch", theme=None)


WHAT_STYLE = {  # timeline mark -> (fill, stroke, shape)
    "Sign": (WARN, WARN, "circle"),
    "Canary touched": (ALARM, ALARM, "diamond"),
    "Alert raised": (INK, INK, "square"),
    "Model warning": (PANEL, MUTE, "circle"),
    "Step sent": (PANEL, DIM, "circle"),
    "Step done": (HELD, HELD, "circle"),
    "Step failed": (ALARM, ALARM, "cross"),
    "Verdict": (VIOLET, VIOLET, "triangle-up"),
    "Release requested": (OK, OK, "circle"),
}


def timeline_chart(rel: list[dict], m: dict):
    rows = []
    for e in rel:
        lane, what = event_mark(e)
        rows.append({"t": e["t"], "lane": lane, "what": what, "summary": e.get("summary", ""),
                     "at": when(e["ts"])})
    # hollow "sent" marks first: the step done at the same moment is drawn over them
    t_max = max(r["t"] for r in rows)
    df = pd.DataFrame(rows)
    df = df.assign(z=(~df["what"].isin(["Step sent", "Model warning"])).astype(int)).sort_values(["z", "t"])
    present = [w for w in WHAT_STYLE if w in set(df["what"])] + sorted(set(df["what"]) - set(WHAT_STYLE))
    style = [WHAT_STYLE.get(w, (DIM, DIM, "circle")) for w in present]
    legend = alt.Legend(title=None, orient="bottom", direction="horizontal", columns=6, symbolSize=110)
    marks = alt.Chart(df).mark_point(size=150, strokeWidth=2, opacity=1).encode(
        x=alt.X("t:Q", title="Seconds since the first event", axis=alt.Axis(grid=True, tickCount=8),
                scale=alt.Scale(domain=[0, t_max + max(1.0, 0.04 * t_max)], nice=False)),
        y=alt.Y("lane:N", sort=list(LANES), title=None, scale=alt.Scale(domain=list(LANES)),
                axis=alt.Axis(labelFontSize=13, labelColor=DIM, tickSize=0, domain=False, labelPadding=10)),
        fill=alt.Fill("what:N", scale=alt.Scale(domain=present, range=[s[0] for s in style]), legend=legend),
        stroke=alt.Stroke("what:N", scale=alt.Scale(domain=present, range=[s[1] for s in style]), legend=legend),
        shape=alt.Shape("what:N", scale=alt.Scale(domain=present, range=[s[2] for s in style]), legend=legend),
        tooltip=[alt.Tooltip("t:Q", title="Seconds", format=".1f"), alt.Tooltip("at:N", title="Time"),
                 alt.Tooltip("what:N", title="Event"), alt.Tooltip("summary:N", title="Detail")])
    layers = [marks]
    t_first, t_last = rel[0]["ts"], rel[-1]["ts"]
    flags = [{"t": round(ts - t_first, 2), "label": label, "py": py}
             for ts, label, py in ((m["alert_raised"], "Detected", 2), (m["contained_at"], "Contained", 16))
             if ts is not None and ts <= t_last]
    if flags:
        fdf = pd.DataFrame(flags)
        layers.insert(0, alt.Chart(fdf).mark_rule(strokeDash=[6, 4], strokeWidth=1.2, color=MUTE).encode(x="t:Q"))
        layers.append(alt.Chart(fdf).mark_text(align="left", baseline="top", dx=5, fontSize=11, color=DIM)
                      .encode(x="t:Q", y=alt.Y("py:Q", scale=None), text="label:N"))
    return chart_style(alt.layer(*layers).properties(height=240))


# ---------- pages ----------
@guarded
def overview() -> None:
    now = time.time()
    status = probe()[0] or {}
    rows = host_rows(api.hosts(), CFG.get("hosts", {}), now, WINDOW_SECONDS)
    active = [a for a in by_newest(api.alerts()) if a["status"] in ACTIVE]
    current = active[0] if active else None
    if current:
        alert_banner(current, review=True)
    else:
        state_banner(rows)

    with st.container(key="rg-row"):
        left, right = st.columns([1.35, 1], gap="medium")
        with left:
            tripped_panel(current, status.get("ml"), "rg-panel-tripped")
        with right, st.container(key="rg-panel-hosts"):
            online = sum(1 for r in rows if r["agent"] == "online")
            html(ui.head("Hosts", f"{online} of {len(rows)} reporting" if rows else "none yet"))
            html(ui.host_list(rows) if rows else
                 ui.empty("No host has reported yet. Start the agent on the victim VM."))
            more = len(active) - OPEN_LISTED
            html(ui.head("Open alerts", str(len(active)), sub=True)
                 + (ui.alert_list(active[:OPEN_LISTED], {a["alert_id"]: when(a.get("window_start")) for a in active})
                    if active else ui.notes(["No open alert."]))
                 + (ui.notes([f"{more} more on the Alerts page."]) if more > 0 else ""))
    risk_panel(api.scores(), now)


def alert_label(a: dict) -> str:
    level = ui.LEVEL_WORDS.get(a["level"], (a["level"], ""))[0]
    target = (a.get("target") or {}).get("name") or "network signs"
    status = ui.ALERT_STATUS_TEXT.get(a["status"], a["status"]).lower()
    return f'{level} on {a["host_id"]}, {target}, opened {when(a.get("window_start"))}, {status}'


def alert_picker(key: str, alerts: list[dict]) -> dict:
    """Pick an alert. The Alerts, Timeline and Evidence pages share the choice ("focus")."""
    labels = {a["alert_id"]: alert_label(a) for a in alerts}
    if st.session_state.get(key) not in labels:
        st.session_state.pop(key, None)
        if st.session_state.get("focus") in labels:
            st.session_state[key] = st.session_state["focus"]
    chosen = st.selectbox("Alert", list(labels), format_func=labels.get, key=key)
    st.session_state["focus"] = chosen
    return next(a for a in alerts if a["alert_id"] == chosen)


def tripped(alert: dict) -> str:
    tiles, _ = signals_from_reasons(alert.get("reasons") or [], RULES)
    return ", ".join(t["legend"] for t in tiles if t["lit"]) or "-"


def alert_table(alerts: list[dict]) -> pd.DataFrame:
    return pd.DataFrame([{
        "Level": ui.LEVEL_WORDS.get(a["level"], (a["level"], ""))[0], "Risk": round(float(a["risk"]), 2),
        "Status": ui.ALERT_STATUS_TEXT.get(a["status"], a["status"]), "Host": a["host_id"],
        "Opened": when(a.get("window_start")),
        "Process": (a.get("target") or {}).get("name", "-"),
        "What tripped": tripped(a), "Alert id": a["alert_id"]} for a in alerts])


ALERT_COLUMNS = {
    "Risk": st.column_config.ProgressColumn("Risk", min_value=0.0, max_value=1.0, format="%.2f"),
    "What tripped": st.column_config.TextColumn("What tripped", width="large"),
}


@guarded
def alerts_page() -> None:
    status = probe()[0] or {}
    alerts = by_newest(api.alerts())
    if not alerts:
        html(ui.title("Alerts") + ui.empty("No alerts yet. When a rule trips on a host, its alert shows up "
                                           "here with the response and the timeline."))
        allowlist_panel()
        return
    with st.container(key="rg-panel-alerts"):
        html(ui.head("All alerts", f"{len(alerts)} in the engine, newest first"))
        st.dataframe(alert_table(alerts), hide_index=True, column_config=ALERT_COLUMNS,
                     height=min(38 + 35 * len(alerts), 250))
        alert = alert_picker("alerts_pick", alerts)
    alert_banner(alert)
    with st.container(key="rg-row"):
        left, right = st.columns([1.35, 1], gap="medium")
        with left:
            tripped_panel(alert, status.get("ml"), "rg-panel-tripped")
        with right:
            verdict_panel(alert)
    allowlist_panel()


def verdict_panel(alert: dict) -> None:
    host = alert["host_id"]
    with st.container(key="rg-panel-verdict"):
        html(ui.head("Your verdict", f"for this alert on {host}"))
        st.caption("Keeps the process stopped and the evidence. After a release or a false "
                   "positive, it puts containment back.")
        if st.button("Confirm attack", key="confirm", type="primary", width="stretch"):
            result = api.verdict(alert["alert_id"], "confirmed")
            if result.get("status") != "confirmed":
                raise RuntimeError("Engine did not confirm the verdict")
            st.success("Alert confirmed. Containment and evidence are kept.")
        html('<div class="rg-rule"></div>')
        st.caption("Undoes the response and allowlists this program and command line.")
        fp_ack = st.checkbox("I checked: this is not an attack", key="fp_ack")
        if st.button("Mark false positive", key="fp", disabled=not fp_ack, width="stretch"):
            result = api.verdict(alert["alert_id"], "false_positive")
            if result.get("status") != "false_positive":
                raise RuntimeError("Engine did not confirm the verdict")
            st.success("Marked as a false positive. The release steps were sent to the agent.")
        html('<div class="rg-rule"></div>')
        st.caption(f"Undoes every containment step on {host}: resume, quarantine release and "
                   f"network isolation.")
        release_ack = st.checkbox(f"Release everything held on {host}", key="release_ack")
        if st.button("Release containment", key="release", disabled=not release_ack, width="stretch"):
            out = api.release_host(host)
            if not out.get("ok"):
                raise RuntimeError("Engine did not confirm the release request")
            n = out.get("actions_queued", 0)
            st.success(f"Release requested for {host}: {n} step{'s' if n != 1 else ''} queued.")


def allowlist_panel() -> None:
    """Targets marked false positive get no more process actions: show them, allow removal."""
    try:
        entries = api.allowlist()
    except Exception:          # older engine without the route
        return
    with st.expander(f"Allowlist ({len(entries)})"):
        st.caption("A false positive allowlists the program and command line: it gets no more "
                   "suspend, kill or quarantine. Remove an entry to watch it again.")
        if not entries:
            st.caption("Empty.")
        for e in entries:
            c1, c2 = st.columns([5, 1], vertical_alignment="center")
            c1.code(e["key"], language=None)
            if c2.button("Remove", key="allow_rm_" + hashlib.sha1(e["key"].encode()).hexdigest()[:12]):
                api.remove_allowlist(e["key"])
                st.success("Removed from the allowlist.")


@guarded
def timeline_page() -> None:
    alerts = by_newest(api.alerts())
    if not alerts:
        html(ui.title("Timeline") + ui.empty("No alerts yet. Each alert gets a timeline: the first signs, "
                                             "the alert, every response step and your verdict."))
        return
    with st.container(key="rg-panel-timeline"):
        alert = alert_picker("timeline_pick", alerts)
        events = api.timeline(alert["alert_id"])
        m = timeline_metrics(events)
        if m["time_to_detect"] is not None:
            parts = [f'Detected <b>{m["time_to_detect"]:.1f} s</b> after the first sign.']
        elif m["alert_raised"] is not None:
            parts = ["Raised without an earlier sign on the timeline."]
        else:
            parts = ["Not raised yet."]
        if m["time_to_contain"] is not None:
            parts.append(f'Contained by {ui.esc(m["contained_by"])} <b>{m["time_to_contain"]:.1f} s</b> after it.')
        else:
            parts.append("Not contained yet.")
        html(ui.head("Attack timeline", "hover a mark for its details") + ui.sentence(" ".join(parts)))
        try:
            rows = host_rows(api.hosts(), {}, time.time(), WINDOW_SECONDS)
            note = next((clock_note(r["clock_offset"]) for r in rows if r["host_id"] == alert["host_id"]), None)
        except Exception:
            note = None
        if note:
            st.caption(f"{note}: the time to detect mixes the two clocks and is off by about that much.")
        rel = relative_times(events)
        if not rel:
            html(ui.empty("No timeline event for this alert yet."))
            return
        shown, later = split_timeline(rel)
        st.altair_chart(timeline_chart(shown, m), width="stretch", theme=None)
        if later:
            analyst = [f"{event_mark(e)[1].lower()} at +{e['t']:.0f} s" for e in later
                       if e["kind"] in ("verdict", "released")]
            rest = len(later) - len(analyst)
            st.caption("Later, left out of the chart: " + ", ".join(analyst[:4])
                       + (f" and {rest} response event{'s' if rest != 1 else ''}" if rest else "")
                       + ". Every event is in the table.")
        with st.expander("Timeline as a table"):
            st.dataframe(pd.DataFrame([{"Seconds": e["t"], "Time": when(e["ts"]), "Event": event_mark(e)[1],
                                        "Detail": e.get("summary", "")} for e in rel]),
                         hide_index=True,
                         column_config={"Seconds": st.column_config.NumberColumn(format="%.1f"),
                                        "Detail": st.column_config.TextColumn(width="large")})


STEP_STATUS = {"pending": "Queued", "delivered": "Sent, no answer yet", "done": "Done", "failed": "Failed",
               "cancelled": "Cancelled"}


@guarded
def evidence_page() -> None:
    alerts = by_newest(api.alerts())
    if not alerts:
        html(ui.title("Evidence") + ui.empty("No alerts yet, so no evidence. Evidence is saved when the agent "
                                             "quarantines a suspect process."))
        return
    with st.container(key="rg-panel-steps"):
        alert = alert_picker("evidence_pick", alerts)
        actions = api.actions(alert["alert_id"])
        html(ui.head("Response steps", "what the agent did for this alert, in order"))
        if not actions:
            html(ui.empty("No response step for this alert yet."))
            return
        rows = []
        for a in actions:
            res = a["result"] or {}
            status = STEP_STATUS.get(a["status"], a["status"])
            if a["status"] == "done" and res.get("ok") is False:
                status = "Failed"
            rows.append({"Step": a["action"]["type"].replace("_", " ").capitalize(), "Status": status,
                         "Finished": when(res.get("finished_at")) if res.get("finished_at") else "-",
                         "Detail": res.get("detail", ""), "Evidence folder": res.get("evidence_path") or "-"})
        st.dataframe(pd.DataFrame(rows), hide_index=True,
                     column_config={"Detail": st.column_config.TextColumn("Detail", width="large")})
    paths = sorted({r["Evidence folder"] for r in rows if r["Evidence folder"] != "-"})
    with st.container(key="rg-panel-files"):
        html(ui.head("Evidence files", "saved by the quarantine step"))
        if not paths:
            html(ui.empty("No evidence folder for this alert. Quarantine saves one."))
        for p in paths:
            resolved = Path(p).resolve()
            if resolved != EVIDENCE_ROOT and resolved.is_relative_to(EVIDENCE_ROOT) and resolved.is_dir():
                st.caption(str(resolved))
                for f in sorted(resolved.iterdir()):
                    with st.expander(f.name):
                        if f.suffix == ".json":
                            st.json(f.read_text())
                        elif f.is_file() and f.stat().st_size < 100_000:
                            st.text(f.read_text(errors="replace"))
                        else:
                            st.caption("Too large to show here.")
            else:
                st.caption(f"Evidence is on the victim VM at {p}. Copy or mount that folder to read it here.")


# ---------- layout ----------
goto = st.session_state.pop("_goto", None)
if goto:
    st.session_state["page"] = goto[0]
    st.session_state["alerts_pick"] = st.session_state["focus"] = goto[1]
if st.session_state.get("page") not in PAGES:          # e.g. "Console" from an older version
    st.session_state.pop("page", None)

html(ui.CSS)
with st.container(key="rg-top"):
    c1, c2, c3 = st.columns([1.1, 2.3, 2.6], vertical_alignment="center", gap="medium")
    c1.markdown(ui.LOGO, unsafe_allow_html=True)
    with c2:
        page = st.radio("Page", PAGES, key="page", horizontal=True, label_visibility="collapsed")
    with c3:
        top_chips()

{"Overview": overview, "Alerts": alerts_page, "Timeline": timeline_page, "Evidence": evidence_page}[page]()

_status = probe()[0]
html(ui.foot([f"Engine {api.url}. The page refreshes every {REFRESH} s.",
              "The agent and the dashboard share one token. Set RG_ANALYST_TOKEN for the engine "
              "and the dashboard to separate them."
              if isinstance(_status, dict) and _status.get("separate_analyst_token") is False else None]))
