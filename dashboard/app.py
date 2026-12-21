"""Owner: C. RansomGuard dashboard (Streamlit). Run from the repository root:
    python -m streamlit run dashboard/app.py

Pages: Overview (hosts, agent liveness, risk over time), Alerts (verdict and release
buttons), Attack timeline (events, time to detect / contain), Evidence (actions and
evidence files). Each page refreshes itself every 2 s.

Host status: the engine's state only reflects alerts and actions, so the dashboard also
checks when the agent last sent a window (dashboard.metrics.host_rows). A host whose
agent stopped reporting shows AGENT OFFLINE instead of OK.
"""
import hashlib
import html
import time
from pathlib import Path

import altair as alt
import pandas as pd
import requests
import streamlit as st

from common.config import load_config
from dashboard.client import Api
from dashboard.metrics import clock_note, format_age, host_rows, relative_times, timeline_metrics

st.set_page_config(page_title="RansomGuard", page_icon="🛡️", layout="wide")
CFG = load_config()
api = Api()
REPO_ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_ROOT = (REPO_ROOT / CFG.get("response", {}).get("quarantine_dir", "quarantine")).resolve()
WINDOW_SECONDS = float(CFG.get("windows", {}).get("seconds", 10))
THR_MEDIUM = float(CFG.get("fusion", {}).get("medium", 0.4))
THR_HIGH = float(CFG.get("fusion", {}).get("high", 0.7))
REFRESH = 2

# status -> (accent colour, short explanation)
STATUS = {
    "OK": ("#22c55e", "Agent reporting, no active alert"),
    "ALERT": ("#f59e0b", "Open alert, not contained yet"),
    "CONTAINED": ("#3b82f6", "Suspect process suspended or killed"),
    "ISOLATED": ("#a855f7", "Network isolation in place"),
    "AGENT OFFLINE": ("#ef4444", "No window from the agent recently"),
    "NO DATA": ("#64748b", "Agent never reported to this engine"),
}
LEVEL_COLOURS = {"LOW": "#64748b", "MEDIUM": "#f59e0b", "HIGH": "#f97316", "CRITICAL": "#ef4444"}
ALERT_STATUS_COLOURS = {"open": "#f59e0b", "contained": "#3b82f6", "confirmed": "#ef4444",
                        "false_positive": "#64748b", "released": "#22c55e"}
KIND_ORDER = ["canary_hit", "burst", "rule_fired", "ml_anomaly", "alert_raised",
              "action_requested", "action_done", "verdict", "released"]

CSS = """
<style>
.block-container {padding-top: 3.5rem;}
.rg-header {display:flex; align-items:center; gap:.75rem; margin-bottom:.25rem;}
.rg-header h1 {font-size:1.7rem; margin:0; padding:0;}
.rg-sub {color:#94a3b8; font-size:.9rem; margin-bottom:1.2rem;}
.rg-card {border:1px solid rgba(148,163,184,.25); border-left:6px solid var(--c);
          border-radius:10px; padding:.85rem 1rem; margin-bottom:.75rem;
          background:rgba(148,163,184,.06);}
.rg-card .top {display:flex; justify-content:space-between; align-items:center; gap:.5rem;}
.rg-card .name {font-weight:700; font-size:1.05rem;}
.rg-card .meta {color:#94a3b8; font-size:.82rem; margin-top:.35rem; line-height:1.5;}
.rg-pill {display:inline-block; padding:.12rem .6rem; border-radius:999px; font-size:.75rem;
          font-weight:700; letter-spacing:.03em; color:#fff; background:var(--c); white-space:nowrap;}
.rg-dot {display:inline-block; width:.6rem; height:.6rem; border-radius:50%;
         background:var(--c); margin-right:.35rem;}
.rg-hint {color:#94a3b8; font-size:.8rem;}
.rg-warn {color:#f59e0b; font-size:.8rem;}
</style>
"""


def pill(text: str, colour: str) -> str:
    return f'<span class="rg-pill" style="--c:{colour}">{html.escape(text)}</span>'


def live(fn):
    """Re-run a page every REFRESH seconds (needs a recent Streamlit; else static)."""
    frag = getattr(st, "fragment", None)
    return frag(run_every=REFRESH)(fn) if frag else fn


def explain_error(exc: Exception) -> str:
    if isinstance(exc, requests.ConnectionError):
        return (f"Engine not reachable at {api.url}. Is uvicorn running and the firewall open "
                f"on port 8000?")
    if isinstance(exc, requests.Timeout):
        return f"Engine at {api.url} did not answer in time."
    if isinstance(exc, requests.HTTPError) and exc.response is not None and exc.response.status_code == 401:
        return "Engine refused the token. Set the same RG_TOKEN for the engine and the dashboard."
    return f"Engine not reachable or request failed: {exc}"


def guarded(fn):
    def wrapper():
        try:
            fn()
        except Exception as exc:  # engine down, bad token...
            st.warning(explain_error(exc))
    wrapper.__name__ = fn.__name__
    return live(wrapper)


def alert_label(a: dict) -> str:
    return f'{a["level"]} · {a["host_id"]} · {a["status"]} · {a["alert_id"]}'


def alert_picker(key: str):
    alerts = api.alerts()
    if not alerts:
        st.info("No alerts yet.")
        return None
    alerts = sorted(alerts, key=lambda a: a.get("window_start", 0), reverse=True)
    labels = {a["alert_id"]: alert_label(a) for a in alerts}
    chosen = st.selectbox("Alert", list(labels), format_func=labels.get, key=key)
    return next(a for a in alerts if a["alert_id"] == chosen)


def alert_table(alerts: list[dict]) -> pd.DataFrame:
    return pd.DataFrame([{
        "level": a["level"], "risk": round(float(a["risk"]), 2), "status": a["status"], "host": a["host_id"],
        "time": pd.to_datetime(a.get("window_start", 0), unit="s"),
        "process": (a.get("target") or {}).get("name", "-"),
        "pid": str((a.get("target") or {}).get("pid", "-")),
        "reasons": "; ".join(a.get("reasons") or []), "alert_id": a["alert_id"]} for a in alerts])


ALERT_COLUMNS = {
    "risk": st.column_config.ProgressColumn("risk", min_value=0.0, max_value=1.0, format="%.2f"),
    "time": st.column_config.DatetimeColumn("window (UTC)", format="YYYY-MM-DD HH:mm:ss"),
    "reasons": st.column_config.TextColumn("reasons", width="large"),
}


def host_card(h: dict) -> str:
    colour, why = STATUS.get(h["status"], ("#64748b", ""))
    agent_colour = {"online": "#22c55e", "offline": "#ef4444"}.get(h["agent"], "#64748b")
    ips = ", ".join(h["ips"]) or "no IP in config"
    alerts = h["open_alerts"]
    clock = clock_note(h.get("clock_offset"))
    return (
        f'<div class="rg-card" style="--c:{colour}">'
        f'<div class="top"><span class="name">{html.escape(h["host_id"])}</span>{pill(h["status"], colour)}</div>'
        f'<div class="meta"><span class="rg-dot" style="--c:{agent_colour}"></span>'
        f'agent {html.escape(h["agent"])} · last window {html.escape(format_age(h["age"]))}<br>'
        f'{html.escape(ips)} · {alerts} open alert{"s" if alerts != 1 else ""}<br>'
        f'<span class="rg-hint">{html.escape(why)}</span>'
        + (f'<br><span class="rg-warn">{html.escape(clock)}: timeline times are shifted</span>' if clock else "")
        + '</div></div>')


@guarded
def overview():
    now = time.time()
    hosts = host_rows(api.hosts(), CFG.get("hosts", {}), now, WINDOW_SECONDS)
    alerts = api.alerts()
    open_alerts = [a for a in alerts if a["status"] in ("open", "contained", "confirmed")]
    scores = api.scores()

    online = sum(h["agent"] == "online" for h in hosts)
    contained = sum(h["status"] in ("CONTAINED", "ISOLATED") for h in hosts)
    recent = [s for s in scores if s["window_start"] >= now - 300]
    peak = max((s["risk"] for s in recent), default=None)
    k1, k2, k3, k4 = st.columns(4)
    k1.metric("Agents online", f"{online} / {len(hosts)}")
    k2.metric("Open alerts", len(open_alerts))
    k3.metric("Hosts contained", contained)
    k4.metric("Peak risk (5 min)", "-" if peak is None else f"{peak:.2f}")

    st.subheader("Hosts")
    if not hosts:
        st.info("No host has reported yet. Start the agent on the victim VM.")
    else:
        cols = st.columns(min(3, len(hosts)))
        for i, h in enumerate(hosts):
            cols[i % len(cols)].markdown(host_card(h), unsafe_allow_html=True)
        if any(h["agent"] != "online" for h in hosts):
            st.caption(f"An agent counts as offline when no window arrived for "
                       f"{int(WINDOW_SECONDS * 4)} s. If the agent is running, check the VM clock "
                       f"and that it can reach {api.url}.")

    st.subheader("Risk over time")
    if scores:
        df = pd.DataFrame(scores)
        df["time"] = pd.to_datetime(df["window_start"], unit="s")
        line = alt.Chart(df).mark_line(point=alt.OverlayMarkDef(size=20)).encode(
            x=alt.X("time:T", title=None),
            y=alt.Y("risk:Q", scale=alt.Scale(domain=[0, 1]), title="risk"),
            color=alt.Color("host_id:N", title="host"),
            tooltip=["host_id", alt.Tooltip("time:T", format="%H:%M:%S"), alt.Tooltip("risk:Q", format=".2f"),
                     *(["level"] if "level" in df else [])])
        rules = [alt.Chart(pd.DataFrame({"y": [thr], "label": [label]})).mark_rule(
                     strokeDash=[4, 4], opacity=.7, color=LEVEL_COLOURS[label]).encode(y="y:Q", tooltip=["label", "y"])
                 for thr, label in ((THR_MEDIUM, "MEDIUM"), (THR_HIGH, "HIGH"))]
        st.altair_chart(alt.layer(*rules, line).properties(height=280), use_container_width=True)
    else:
        st.info("No windows received yet. Start the agent and the sensor.")

    if open_alerts:
        st.subheader("Open alerts")
        st.dataframe(alert_table(open_alerts), use_container_width=True, hide_index=True,
                     column_config=ALERT_COLUMNS)


@guarded
def alerts_page():
    alerts = api.alerts()
    if not alerts:
        st.info("No alerts yet.")
        return
    alerts = sorted(alerts, key=lambda a: a.get("window_start", 0), reverse=True)
    st.dataframe(alert_table(alerts), use_container_width=True, hide_index=True, column_config=ALERT_COLUMNS)
    alert = alert_picker("alerts_pick")
    if alert is None:
        return
    target = alert.get("target") or {}
    st.markdown(
        f'{pill(alert["level"], LEVEL_COLOURS.get(alert["level"], "#64748b"))} '
        f'{pill(alert["status"], ALERT_STATUS_COLOURS.get(alert["status"], "#64748b"))} '
        f'&nbsp;risk <b>{float(alert["risk"]):.2f}</b> on <b>{html.escape(alert["host_id"])}</b>'
        + (f' · process <code>{html.escape(str(target.get("name")))}</code> pid {html.escape(str(target.get("pid")))}'
           if target else ""), unsafe_allow_html=True)
    if alert.get("reasons"):
        st.markdown("\n".join(f"- {r}" for r in alert["reasons"]))

    st.markdown("##### Analyst actions")
    b1, b2, b3 = st.columns(3)
    with b1:
        st.caption("Keep containment and evidence. After a release or a false positive, "
                   "Confirm puts containment back.")
        if st.button("Confirm", key="confirm", type="primary", use_container_width=True):
            result = api.verdict(alert["alert_id"], "confirmed")
            if result.get("status") != "confirmed":
                raise RuntimeError("Engine did not confirm the verdict")
            st.success("Alert confirmed. Containment and evidence are kept.")
    with b2:
        fp_ack = st.checkbox("I confirm marking this alert as a false positive", key="fp_ack")
        if st.button("False positive", key="fp", disabled=not fp_ack, use_container_width=True):
            result = api.verdict(alert["alert_id"], "false_positive")
            if result.get("status") != "false_positive":
                raise RuntimeError("Engine did not confirm the verdict")
            st.success("Marked as false positive: release actions were requested.")
    with b3:
        release_ack = st.checkbox("I confirm releasing containment for this host", key="release_ack")
        if st.button("Release containment", key="release", disabled=not release_ack, use_container_width=True):
            out = api.release_host(alert["host_id"])
            if not out.get("ok"):
                raise RuntimeError("Engine did not confirm the release request")
            st.success(f'Release requested for {alert["host_id"]} ({out.get("actions_queued", 0)} actions).')
    allowlist_panel()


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
            c1, c2 = st.columns([5, 1])
            c1.code(e["key"], language=None)
            if c2.button("Remove", key="allow_rm_" + hashlib.sha1(e["key"].encode()).hexdigest()[:12]):
                api.remove_allowlist(e["key"])
                st.success("Removed from the allowlist.")


@guarded
def timeline_page():
    alert = alert_picker("timeline_pick")
    if alert is None:
        return
    events = api.timeline(alert["alert_id"])
    m = timeline_metrics(events)
    c1, c2, c3 = st.columns(3)
    fmt = lambda v: "-" if v is None else f"{v:.1f} s"
    c1.metric("Time to detect", fmt(m["time_to_detect"]))
    c2.metric(f'Time to contain ({m["contained_by"] or "-"})', fmt(m["time_to_contain"]))
    c3.metric("Level", alert["level"])
    try:
        rows = host_rows(api.hosts(), {}, time.time(), WINDOW_SECONDS)
        note = next((clock_note(r["clock_offset"]) for r in rows if r["host_id"] == alert["host_id"]), None)
    except Exception:
        note = None
    if note:
        st.caption(f"{note}: time to detect mixes the two clocks and is off by about that much.")
    rel = relative_times(events)
    if not rel:
        st.info("No timeline events yet.")
        return
    df = pd.DataFrame([{"t": e["t"], "kind": e["kind"], "summary": e["summary"]} for e in rel])
    chart = alt.Chart(df).mark_circle(size=160, opacity=.9).encode(
        x=alt.X("t:Q", title="seconds since first event"),
        y=alt.Y("kind:N", title=None, sort=KIND_ORDER),
        color=alt.Color("kind:N", legend=None, sort=KIND_ORDER), tooltip=["t", "kind", "summary"])
    marks = []
    for ts, label in ((m["alert_raised"], "alert raised"), (m["contained_at"], "contained")):
        if ts is not None:
            marks.append({"t": round(ts - rel[0]["ts"], 2), "label": label})
    if marks:
        mdf = pd.DataFrame(marks)
        chart = chart + alt.Chart(mdf).mark_rule(strokeDash=[4, 4], opacity=.5).encode(x="t:Q", tooltip=["label", "t"])
    st.altair_chart(chart.properties(height=320), use_container_width=True)
    st.dataframe(df, use_container_width=True, hide_index=True,
                 column_config={"t": st.column_config.NumberColumn("t (s)", format="%.2f"),
                                "summary": st.column_config.TextColumn("summary", width="large")})


@guarded
def evidence_page():
    alert = alert_picker("evidence_pick")
    if alert is None:
        return
    actions = api.actions(alert["alert_id"])
    if not actions:
        st.info("No actions for this alert yet.")
        return
    rows = []
    for a in actions:
        res = a["result"] or {}
        rows.append({"action": a["action"]["type"], "status": a["status"], "ok": res.get("ok"),
                     "detail": res.get("detail", ""), "evidence_path": res.get("evidence_path")})
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True,
                 column_config={"ok": st.column_config.CheckboxColumn("ok"),
                                "detail": st.column_config.TextColumn("detail", width="large")})
    for p in {r["evidence_path"] for r in rows if r["evidence_path"]}:
        folder = Path(p)
        resolved = folder.resolve()
        if resolved != EVIDENCE_ROOT and resolved.is_relative_to(EVIDENCE_ROOT) and resolved.is_dir():
            st.subheader(str(resolved))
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


ML_NOTES = {"stub": "No trained model (ml/model has only the stub meta.json).",
            "off": "The ML scorer could not be loaded (see the engine log).",
            "error": "ML scoring failed (see the engine log)."}


def sidebar_status() -> None:
    status = None
    try:
        try:
            status = api.status()
        except requests.HTTPError as exc:
            if exc.response is None or exc.response.status_code != 404:
                raise
            api.hosts()                    # older engine without /v1/status
        st.sidebar.markdown('<span class="rg-dot" style="--c:#22c55e"></span>Engine connected',
                            unsafe_allow_html=True)
    except Exception as exc:
        st.sidebar.markdown('<span class="rg-dot" style="--c:#ef4444"></span>Engine unreachable',
                            unsafe_allow_html=True)
        st.sidebar.caption(explain_error(exc))
    if isinstance(status, dict):
        ml = status.get("ml")
        if ml == "on":
            st.sidebar.markdown('<span class="rg-dot" style="--c:#22c55e"></span>ML model loaded',
                                unsafe_allow_html=True)
        elif ml:
            st.sidebar.markdown('<span class="rg-dot" style="--c:#f59e0b"></span>ML off, rules only',
                                unsafe_allow_html=True)
            st.sidebar.caption(ML_NOTES.get(ml, "") + " Without a canary hit or network evidence, "
                               "alerts stay at MEDIUM.")
        if status.get("separate_analyst_token") is False:
            st.sidebar.caption("The agent and the dashboard share one token. Set RG_ANALYST_TOKEN "
                               "for the engine and the dashboard to separate them.")
    st.sidebar.caption(f"{api.url} · refresh every {REFRESH} s")


PAGES = {"Overview": overview, "Alerts": alerts_page, "Attack timeline": timeline_page,
         "Evidence": evidence_page}
st.markdown(CSS, unsafe_allow_html=True)
st.markdown('<div class="rg-header"><h1>🛡️ RansomGuard</h1></div>'
            '<div class="rg-sub">Hybrid ransomware detection: host agent, network sensor and ML, '
            'with automatic containment.</div>', unsafe_allow_html=True)
page = st.sidebar.radio("Page", list(PAGES))
sidebar_status()
PAGES[page]()
