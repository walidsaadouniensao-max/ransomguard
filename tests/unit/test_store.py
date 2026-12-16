from common.schemas import (
    Action, ActionResult, ActionType, Alert, AlertStatus, HostFeatures, Level, NetFeatures,
    TimelineEvent, TimelineKind,
)
from engine.store import Store


def make_store():
    s = Store(":memory:")
    s.init()
    return s


def test_features_roundtrip_and_replace():
    s = make_store()
    hf = HostFeatures(host_id="v", window_start=10, window_end=20, files_modified=5)
    s.put_host_features(hf)
    s.put_host_features(hf.model_copy(update={"files_modified": 9}))
    assert s.get_host_features("v", 10).files_modified == 9
    assert s.get_host_features("v", 20) is None
    nf = NetFeatures(host_ip="1.2.3.4", window_start=10, window_end=20, smb_write_ops=3)
    s.put_net_features(nf, "v")
    assert s.get_net_features("v", 10)[0].smb_write_ops == 3


def test_alert_lifecycle():
    s = make_store()
    a = Alert(alert_id="a1", host_id="v", window_start=10, risk=0.8, level=Level.HIGH)
    s.save_alert(a, last_window=10, seen_window=10, calm_windows=0, created_at=1.0)
    assert s.get_alert("a1").level == Level.HIGH
    assert s.active_alert_row("v", 0)["alert"].alert_id == "a1"
    assert s.active_alert_row("v", 11) is None             # last suspicious window too old
    s.set_alert_status("a1", "contained")
    assert s.get_alert("a1").status == AlertStatus.contained
    s.set_alert_status("a1", "false_positive")
    assert s.active_alert_row("v", 0) is None
    assert [x.alert_id for x in s.list_alerts(status="false_positive")] == ["a1"]


def test_action_delivery_and_redelivery():
    s = make_store()
    act = Action(action_id="x1", alert_id="a1", host_id="v", type=ActionType.suspend, created_at=1.0)
    s.add_action(act)
    assert [a.action_id for a in s.deliver_actions("v", now=100, redeliver_after=15)] == ["x1"]
    assert s.deliver_actions("v", now=105, redeliver_after=15) == []          # already delivered
    assert len(s.deliver_actions("v", now=116, redeliver_after=15)) == 1      # no result: redeliver
    assert s.deliver_actions("other", now=200, redeliver_after=15) == []
    assert s.set_action_result(ActionResult(action_id="x1", ok=True, finished_at=2.0))
    assert s.deliver_actions("v", now=500, redeliver_after=15) == []
    assert s.get_action("x1")["status"] == "done"
    assert not s.set_action_result(ActionResult(action_id="nope", ok=True, finished_at=2.0))


def test_action_result_is_first_write_wins():
    s = make_store()
    act = Action(action_id="x1", alert_id="a1", host_id="v", type=ActionType.suspend, created_at=1.0)
    s.add_action(act)
    s.deliver_actions("v", 2, 15)
    assert s.set_action_result(ActionResult(action_id="x1", ok=True, finished_at=3.0))
    assert not s.set_action_result(ActionResult(action_id="x1", ok=False, detail="replayed conflict", finished_at=4.0))
    assert ActionResult.model_validate_json(s.get_action("x1")["result"]).ok is True


def test_file_database_survives_close_and_reopen(tmp_path):
    path = tmp_path / "nested" / "engine.db"
    s = Store(str(path))
    s.put_host_features(HostFeatures(host_id="v", window_start=10, window_end=20, files_modified=2))
    s.close()
    reopened = Store(str(path))
    assert reopened.get_host_features("v", 10).files_modified == 2
    reopened.close()


def test_cancel_pending_keeps_release_types():
    s = make_store()
    for i, t in enumerate([ActionType.kill, ActionType.resume]):
        s.add_action(Action(action_id=f"x{i}", alert_id="a1", host_id="v", type=t, created_at=1.0))
    assert s.cancel_pending("a1", keep_types=("resume",)) == 1
    assert [a.type for a in s.deliver_actions("v", 10, 15)] == [ActionType.resume]


def test_timeline_order_and_allowlist():
    s = make_store()
    for ts in (5.0, 1.0):
        s.add_timeline(TimelineEvent(ts=ts, host_id="v", alert_id="a1",
                                     kind=TimelineKind.rule_fired, summary=str(ts)))
    assert [e.ts for e in s.list_timeline("a1")] == [1.0, 5.0]
    assert not s.is_allowed("k")
    s.allow("k", 1.0)
    assert s.is_allowed("k")
