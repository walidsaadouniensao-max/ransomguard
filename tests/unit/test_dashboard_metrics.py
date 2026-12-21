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
                     "clock_offset": None}]


def test_engine_receive_time_wins_over_a_wrong_vm_clock():
    """VM clock 1 hour behind: its windows look old, but the engine got one 5 s ago."""
    hosts = [{"host_id": "victim", "last_seen": 9_983.0 - 3600, "last_received": 9_995.0,
              "state": "OK", "open_alerts": 0}]
    row = host_rows(hosts, {}, now=10_000.0)[0]
    assert row["agent"] == "online" and row["status"] == "OK"
    assert round(row["clock_offset"]) == -3600
    assert clock_note(row["clock_offset"]) == "VM clock about 3600 s behind the engine"


def test_receive_time_also_detects_a_stopped_agent():
    hosts = [{"host_id": "victim", "last_seen": 9_000.0, "last_received": 9_012.0, "state": "OK", "open_alerts": 0}]
    row = host_rows(hosts, {}, now=10_000.0)[0]
    assert row["status"] == "AGENT OFFLINE" and clock_note(row["clock_offset"]) is None


def test_format_age():
    assert format_age(None) == "never"
    assert format_age(12) == "12 s ago"
    assert format_age(600) == "10 min ago"
    assert format_age(7200) == "2 h ago"
