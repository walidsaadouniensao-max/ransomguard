"""Owner: C. RansomGuard dashboard (Streamlit). Run:  streamlit run dashboard/app.py

Pages: Overview (hosts, risk over time), Alerts (verdict and release buttons),
Attack timeline (events, time to detect / contain), Evidence (actions and evidence files).
Each page refreshes itself every 2 s.
"""
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

from common.config import load_config
from dashboard.client import Api
from dashboard.metrics import relative_times, timeline_metrics

st.set_page_config(page_title="RansomGuard", layout="wide")
api = Api()
REPO_ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_ROOT = (REPO_ROOT / load_config().get("response", {}).get("quarantine_dir", "quarantine")).resolve()
REFRESH = 2


def live(fn):
    """Re-run a page every REFRESH seconds (needs a recent Streamlit; else static)."""
    frag = getattr(st, "fragment", None)
    return frag(run_every=REFRESH)(fn) if frag else fn


def guarded(fn):
    def wrapper():
        try:
            fn()
        except Exception as exc:  # engine down, bad token...
            st.warning(f"Engine not reachable or request failed: {exc}")
    wrapper.__name__ = fn.__name__
    return live(wrapper)


def alert_picker(key: str):
    alerts = api.alerts()
    if not alerts:
        st.info("No alerts yet.")
        return None
    labels = {a["alert_id"]: f'{a["alert_id"]} · {a["level"]} · {a["host_id"]} · {a["status"]}'
              for a in alerts}
    chosen = st.selectbox("Alert", list(labels), format_func=labels.get, key=key)
    return next(a for a in alerts if a["alert_id"] == chosen)


@guarded
def overview():
    hosts = api.hosts()
    open_alerts = [a for a in api.alerts() if a["status"] in ("open", "contained")]
    c1, c2 = st.columns(2)
    c1.metric("Hosts", len(hosts))
    c2.metric("Open alerts", len(open_alerts))
    if hosts:
        st.dataframe(pd.DataFrame(hosts), use_container_width=True, hide_index=True)
    scores = api.scores()
    if scores:
        df = pd.DataFrame(scores)
        df["time"] = pd.to_datetime(df["window_start"], unit="s")
        st.subheader("Risk over time")
        st.line_chart(df.pivot_table(index="time", columns="host_id", values="risk"))
    else:
        st.info("No windows received yet. Start the agent and the sensor.")
    if open_alerts:
        st.subheader("Open alerts")
        st.dataframe(pd.DataFrame(open_alerts)[["alert_id", "level", "risk", "status", "host_id", "reasons"]],
                     use_container_width=True, hide_index=True)


@guarded
def alerts_page():
    alerts = api.alerts()
    if not alerts:
        st.info("No alerts yet.")
        return
    rows = [{"alert_id": a["alert_id"], "level": a["level"], "risk": round(a["risk"], 2),
             "status": a["status"], "host": a["host_id"],
             "target": (a.get("target") or {}).get("name", "-"),
             "pid": (a.get("target") or {}).get("pid", "-"),
             "reasons": "; ".join(a["reasons"])} for a in alerts]
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
    alert = alert_picker("alerts_pick")
    if alert is None:
        return
    b1, b2, b3 = st.columns(3)
    if b1.button("Confirm", key="confirm"):
        result = api.verdict(alert["alert_id"], "confirmed")
        if result.get("status") != "confirmed":
            raise RuntimeError("Engine did not confirm the verdict")
        st.success("Alert confirmed. Containment and evidence are kept.")
    fp_ack = st.checkbox("I confirm marking this alert as a false positive", key="fp_ack")
    if b2.button("False positive", key="fp", disabled=not fp_ack):
        result = api.verdict(alert["alert_id"], "false_positive")
        if result.get("status") != "false_positive":
            raise RuntimeError("Engine did not confirm the verdict")
        st.success("Marked as false positive: release actions were requested.")
    release_ack = st.checkbox("I confirm releasing containment for this host", key="release_ack")
    if b3.button("Release containment", key="release", disabled=not release_ack):
        out = api.release_host(alert["host_id"])
        if not out.get("ok"):
            raise RuntimeError("Engine did not confirm the release request")
        st.success(f'Release requested for {alert["host_id"]} ({out.get("actions_queued", 0)} actions).')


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
    rel = relative_times(events)
    if not rel:
        st.info("No timeline events yet.")
        return
    df = pd.DataFrame([{"t": e["t"], "kind": e["kind"], "summary": e["summary"]} for e in rel])
    chart = alt.Chart(df).mark_circle(size=140).encode(
        x=alt.X("t:Q", title="seconds since first event"),
        y=alt.Y("kind:N", title=None, sort=["canary_hit", "burst", "rule_fired", "ml_anomaly", "alert_raised",
                                            "action_requested", "action_done", "verdict", "released"]),
        color=alt.Color("kind:N", legend=None), tooltip=["t", "kind", "summary"])
    st.altair_chart(chart, use_container_width=True)
    st.dataframe(df, use_container_width=True, hide_index=True)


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
    st.dataframe(pd.DataFrame(rows), use_container_width=True, hide_index=True)
    for p in {r["evidence_path"] for r in rows if r["evidence_path"]}:
        folder = Path(p)
        resolved = folder.resolve()
        if resolved != EVIDENCE_ROOT and resolved.is_relative_to(EVIDENCE_ROOT) and resolved.is_dir():
            st.subheader(str(resolved))
            for f in sorted(resolved.iterdir()):
                if f.suffix == ".json":
                    st.json(f.read_text())
                elif f.is_file() and f.stat().st_size < 100_000:
                    st.text(f"{f.name}\n{f.read_text(errors='replace')}")
        else:
            st.caption(f"Evidence is on the victim VM at {p}. Copy or mount that folder to read it here.")


PAGES = {"Overview": overview, "Alerts": alerts_page, "Attack timeline": timeline_page,
         "Evidence": evidence_page}
st.title("RansomGuard")
PAGES[st.sidebar.radio("Page", list(PAGES))]()
