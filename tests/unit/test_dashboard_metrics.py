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
