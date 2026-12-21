from dashboard.metrics import relative_times, timeline_metrics


def ev(ts, kind, **data):
    return {"ts": ts, "kind": kind, "summary": kind, "data": data}


def test_metrics_for_a_full_attack():
    events = [
        ev(130, "action_done", action_type="kill", ok=True),
        ev(100, "rule_fired"),
        ev(112, "alert_raised"),
        ev(113, "action_done", action_type="suspend", ok=True),
        ev(105, "ml_anomaly"),
    ]
    m = timeline_metrics(events)
    assert m["first_suspicious"] == 100 and m["alert_raised"] == 112
    assert m["time_to_detect"] == 12 and m["time_to_contain"] == 30 and m["contained_by"] == "kill"


def test_falls_back_to_suspend_and_ignores_failed_actions_and_warnings():
    events = [
        ev(50, "ml_anomaly", warning=True),                  # scorer warning is not an attack sign
        ev(100, "canary_hit"), ev(101, "alert_raised"),
        ev(102, "action_done", action_type="kill", ok=False),
        ev(103, "action_done", action_type="suspend", ok=True),
    ]
    m = timeline_metrics(events)
    assert m["first_suspicious"] == 100
    assert m["contained_by"] == "suspend" and m["time_to_contain"] == 3


def test_missing_pieces_give_none():
    m = timeline_metrics([ev(100, "alert_raised")])
    assert m["time_to_detect"] is None and m["time_to_contain"] is None and m["contained_by"] is None
    assert timeline_metrics([])["first_suspicious"] is None


def test_relative_times():
    out = relative_times([ev(110, "b"), ev(100, "a")])
    assert [e["t"] for e in out] == [0.0, 10.0] and out[0]["kind"] == "a"
    assert relative_times([]) == []


# ---------- host status ----------
from dashboard.metrics import agent_status, clock_note, format_age, host_rows  # noqa: E402


def test_agent_is_online_while_windows_arrive():
    assert agent_status(1000.0, 1012.0, 10) == ("online", 12.0)
    assert agent_status(1000.0, 1040.0, 10)[0] == "online"


def test_agent_is_offline_after_missed_windows():
    assert agent_status(1000.0, 1041.0, 10)[0] == "offline"
    assert agent_status(None, 1000.0) == ("never", None)


def test_clock_skew_counts_as_fresh():
    assert agent_status(1005.0, 1000.0) == ("online", 0.0)


def test_stopped_agent_is_not_shown_as_ok():
    hosts = [{"host_id": "victim", "last_seen": 100.0, "state": "OK", "open_alerts": 0}]
    [row] = host_rows(hosts, {}, now=10_000.0)
    assert row["agent"] == "offline" and row["status"] == "AGENT OFFLINE"


def test_running_agent_is_ok():
    hosts = [{"host_id": "victim", "last_seen": 9_990.0, "state": "OK", "open_alerts": 0}]
    assert host_rows(hosts, {}, now=10_000.0)[0]["status"] == "OK"


def test_containment_stays_visible_when_agent_is_offline():
    hosts = [{"host_id": "victim", "last_seen": 100.0, "state": "isolated", "open_alerts": 1}]
    row = host_rows(hosts, {}, now=10_000.0)[0]
    assert row["status"] == "ISOLATED" and row["agent"] == "offline"


def test_configured_host_that_never_reported():
    rows = host_rows([], {"victim-ubuntu": {"ips": ["192.168.56.101"]}}, now=1.0)
    assert rows == [{"host_id": "victim-ubuntu", "last_seen": None, "state": None, "open_alerts": 0,
                     "agent": "never", "age": None, "status": "NO DATA", "ips": ["192.168.56.101"],
                     "clock_offset": None, "received_age": None}]


def test_engine_receive_time_wins_over_a_wrong_vm_clock():
    """VM clock 1 hour behind: its windows look old, but the engine got one 5 s ago."""
    hosts = [{"host_id": "victim", "last_seen": 9_983.0 - 3600, "last_received": 9_995.0,
              "state": "OK", "open_alerts": 0}]
    row = host_rows(hosts, {}, now=10_000.0)[0]
    assert row["agent"] == "online" and row["status"] == "OK"
    assert round(row["clock_offset"]) == -3600
    assert clock_note(row["clock_offset"]) == "VM clock about 3600 s behind the engine"
    assert row["received_age"] == 5.0          # the page says "Last window 5 s ago"


def test_receive_time_also_detects_a_stopped_agent():
    hosts = [{"host_id": "victim", "last_seen": 9_000.0, "last_received": 9_012.0, "state": "OK", "open_alerts": 0}]
    row = host_rows(hosts, {}, now=10_000.0)[0]
    assert row["status"] == "AGENT OFFLINE" and clock_note(row["clock_offset"]) is None


def test_format_age():
    assert format_age(None) == "never"
    assert format_age(12) == "12 s ago"
    assert format_age(600) == "10 min ago"
    assert format_age(7200) == "2 h ago"


# ---------- what tripped, response steps, timeline lanes ----------
from dashboard.metrics import (event_mark, format_span, ladder_steps, parse_reason,  # noqa: E402
                               signals_from_reasons)

RULES = {"host": {"canary_hits": {"min": 1}, "ext_changes": {"min": 20}, "files_modified": {"min": 100}},
         "net": {"smb_rename_ops": {"min": 20}, "dns_nxdomain_ratio": {"min": 0.5}}}


def test_parse_reason_reads_engine_reasons():
    assert parse_reason("ext_changes>=20 (got 48)") == ("ext_changes", 48.0)
    assert parse_reason("net: smb_rename_ops>=20 (got 34)") == ("smb_rename_ops", 34.0)
    assert parse_reason("ml_score 0.83") == ("ml_score", 0.83)
    assert parse_reason("python3 pid 7 attacked again after being resumed") == (None, None)


def test_tiles_light_up_for_the_rules_that_fired():
    tiles, notes = signals_from_reasons(
        ["ext_changes>=20 (got 48)", "net: dns_nxdomain_ratio>=0.5 (got 0.75)", "canary_hits>=1 (got 1)",
         "python3 pid 7 attacked again after being resumed", "new_rule>=3 (got 4)"], RULES, ml_state="on")
    by = {t["key"]: t for t in tiles}
    assert len(tiles) == 10
    assert by["ext_changes"]["lit"] and by["ext_changes"]["text"] == "48 files, trips at 20"
    assert by["dns_nxdomain_ratio"]["text"] == "75% failed, trips at 50%"
    assert by["canary_hits"]["text"] == "1 hit"
    assert not by["files_modified"]["lit"] and by["files_modified"]["text"] == "Trips at 100 files"
    assert not by["ml_score"]["off"] and by["ml_score"]["text"] == "Trips at 0.50"
    # a reason that is not one of the tiles is kept, not dropped
    assert notes == ["python3 pid 7 attacked again after being resumed", "new_rule>=3 (got 4)"]


def test_model_tile_says_when_there_is_no_model():
    tiles, _ = signals_from_reasons([], RULES, ml_state="stub")
    ml = next(t for t in tiles if t["key"] == "ml_score")
    assert ml["off"] and ml["text"] == "No trained model"
    assert next(t for t in signals_from_reasons([], RULES, "error")[0] if t["key"] == "ml_score")["text"] \
        == "Model not loaded"


def act(type_, status, ok=None, finished_at=None, detail=""):
    result = None if ok is None else {"ok": ok, "detail": detail, "finished_at": finished_at}
    return {"action": {"type": type_}, "status": status, "result": result}


def states(steps):
    return [s["state"] for s in steps]


def test_ladder_for_a_critical_alert_in_progress():
    actions = [act("suspend", "done", True, 105.0), act("kill", "done", True, 107.5),
               act("quarantine", "delivered")]
    steps = ladder_steps("CRITICAL", actions, t0=100.0)
    assert states(steps) == ["done", "done", "sent", "waiting"]
    assert steps[0]["text"] == "Done at +5.0 s" and steps[1]["at"] == 7.5


def test_ladder_medium_only_suspends_and_shows_a_resume():
    steps = ladder_steps("MEDIUM", [act("suspend", "done", True, 1.0), act("resume", "done", True, 9.0)], t0=0.0)
    assert states(steps) == ["undone", "not_needed", "not_needed", "not_needed"]
    assert steps[0]["text"] == "Resumed later" and steps[1]["text"] == "Only from High"
    assert steps[3]["text"] == "Only at Critical"


def test_ladder_failed_step_blocks_the_process_steps_but_not_isolation():
    actions = [act("suspend", "failed", False, 3.0, detail="DRY-RUN: would suspend 7"), act("isolate", "pending")]
    steps = ladder_steps("CRITICAL", actions, t0=0.0)
    assert states(steps) == ["failed", "blocked", "blocked", "queued"]
    assert steps[0]["text"] == "Failed: DRY-RUN: would suspend 7"


def test_ladder_without_target_and_cancelled_steps():
    assert states(ladder_steps("CRITICAL", [], has_target=False)) == ["no_target"] * 3 + ["waiting"]
    steps = ladder_steps("HIGH", [act("suspend", "cancelled")], alert_status="false_positive")
    assert states(steps) == ["cancelled", "not_run", "not_run", "not_needed"]


def test_ladder_without_alert_says_when_each_step_runs():
    steps = ladder_steps(None, [])
    assert [s["text"] for s in steps] == ["Runs from Medium", "Runs from High", "Runs from High", "Runs at Critical"]


def test_event_lanes_and_span():
    assert event_mark({"kind": "canary_hit"}) == ("Signs", "Canary touched")
    assert event_mark({"kind": "action_done", "data": {"ok": False}}) == ("Response", "Step failed")
    assert event_mark({"kind": "ml_anomaly", "data": {"warning": True}}) == ("Engine", "Model warning")
    assert event_mark({"kind": "verdict"}) == ("Analyst", "Verdict")
    assert format_span(40) == "40 s" and format_span(600) == "10 min" and format_span(None) == "-"


def test_long_analyst_delay_is_kept_out_of_the_chart():
    from dashboard.metrics import split_timeline
    rel = [{"t": 0.0, "kind": "rule_fired"}, {"t": 12.0, "kind": "alert_raised"},
           {"t": 340.0, "kind": "released"}, {"t": 341.0, "kind": "action_done"}]
    shown, later = split_timeline(rel)
    assert [e["t"] for e in shown] == [0.0, 12.0] and [e["t"] for e in later] == [340.0, 341.0]
    quick = rel[:2] + [{"t": 20.0, "kind": "verdict"}]
    assert split_timeline(quick) == (quick, [])
