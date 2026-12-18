import pytest

from common.schemas import (
    ActionResult, ActionType as T, AlertStatus, HostFeatures, Level, NetFeatures, ProcRef,
    TimelineKind,
)
from engine.pipeline import Pipeline
from engine.store import Store

IP = "192.168.56.101"
PROC = ProcRef(pid=4242, create_time=1.5, name="python3", exe="/usr/bin/python3",
               cmdline=["python3", "ransim.py"], write_bytes=100)


class FakeScorer:
    def __init__(self, value=0.0):
        self.value = value

    def score(self, hf):
        return self.value


class BrokenScorer:
    def score(self, hf):
        raise FileNotFoundError("ml/model/iforest.joblib")


@pytest.fixture
def clock():
    return [10_000.0]


@pytest.fixture
def make(cfg, clock):
    def _make(scorer=None):
        store = Store(":memory:")
        return Pipeline(store, cfg, scorer, now=lambda: clock[0]), store
    return _make


def hf(ws, **kw):
    kw.setdefault("top_procs", [PROC])
    return HostFeatures(host_id="victim", window_start=ws, window_end=ws + 10, **kw)


def nf(ws, **kw):
    return NetFeatures(host_ip=IP, window_start=ws, window_end=ws + 10, **kw)


def drain(pipe, host="victim"):
    return pipe.next_actions(host)


def ok(action, t=0.0):
    return ActionResult(action_id=action.action_id, ok=True, detail="done", finished_at=t)


def test_quiet_windows_make_no_alert_but_record_scores(make):
    pipe, store = make()
    for ws in (100, 110, 120):
        pipe.on_host_features(hf(ws))
    assert store.list_alerts() == []
    assert [s["risk"] for s in store.list_scores("victim")] == [0.0, 0.0, 0.0]


def test_canary_hit_runs_the_full_ladder(make):
    pipe, store = make()
    pipe.on_host_features(hf(100, canary_hits=1))
    alerts = store.list_alerts()
    assert len(alerts) == 1 and alerts[0].level == Level.CRITICAL and alerts[0].risk == 1.0
    assert alerts[0].target.pid == 4242

    seen = []
    for _ in range(4):
        acts = drain(pipe)
        assert len(acts) == 1                       # one step at a time
        assert drain(pipe) == []                    # not re-sent before the redeliver delay
        seen.append(acts[0].type)
        pipe.on_action_result(ok(acts[0]))
    assert seen == [T.suspend, T.kill, T.quarantine, T.isolate]
    assert drain(pipe) == []
    assert store.get_alert(alerts[0].alert_id).status == AlertStatus.contained
    assert pipe.host_state("victim") == "isolated"

    kinds = [e.kind for e in store.list_timeline(alerts[0].alert_id)]
    assert kinds.count(TimelineKind.action_requested) == 4
    assert kinds.count(TimelineKind.action_done) == 4
    assert TimelineKind.alert_raised in kinds


def test_consecutive_attack_windows_share_one_alert(make):
    pipe, store = make(FakeScorer(0.9))
    for ws in (100, 110, 120):
        pipe.on_host_features(hf(ws, ext_changes=30, high_entropy_writes=20))
    assert len(store.list_alerts()) == 1


def test_late_network_features_escalate_the_same_alert(make):
    pipe, store = make()
    pipe.on_host_features(hf(100, ransom_note_seen=True, ext_changes=30))   # host 0.84 -> 0.42
    alert = store.list_alerts()[0]
    assert alert.level == Level.MEDIUM
    first = drain(pipe)
    assert [a.type for a in first] == [T.suspend]
    pipe.on_action_result(ok(first[0]))

    pipe.on_net_features(nf(100, smb_rename_ops=25))                         # network arrives late
    alert = store.list_alerts()[0]
    assert len(store.list_alerts()) == 1 and alert.level == Level.CRITICAL
    assert alert.net_rule_score > 0.5
    assert [a.type for a in drain(pipe)] == [T.kill]                         # ladder continues


def test_medium_alert_resumes_after_two_calm_windows(make):
    pipe, store = make(FakeScorer(0.5))
    pipe.on_host_features(hf(100, ext_changes=30, high_entropy_writes=20))   # 0.40 + 0.15
    alert = store.list_alerts()[0]
    assert alert.level == Level.MEDIUM
    act = drain(pipe)[0]
    pipe.on_action_result(ok(act))

    pipe.scorer.value = 0.0
    pipe.on_host_features(hf(110))
    assert drain(pipe) == []                                                 # one calm window
    pipe.on_host_features(hf(120))
    assert [a.type for a in drain(pipe)] == [T.resume]
    assert store.get_alert(alert.alert_id).status == AlertStatus.released


def test_false_positive_releases_and_allowlists(make):
    pipe, store = make()
    pipe.on_host_features(hf(100, canary_hits=1))
    alert = store.list_alerts()[0]
    for _ in range(3):
        pipe.on_action_result(ok(drain(pipe)[0]))                            # suspend, kill, quarantine
    pipe.on_action_result(ok(drain(pipe)[0]))                                # isolate

    out = pipe.verdict(alert.alert_id, "false_positive")
    assert out.status == AlertStatus.false_positive
    assert {a.type for a in drain(pipe)} == {T.release_quarantine, T.release_isolation}
    assert store.is_allowed("/usr/bin/python3::python3 ransim.py")

    pipe.on_host_features(hf(300, canary_hits=1))                            # same program again
    new_alert = [a for a in store.list_alerts() if a.alert_id != alert.alert_id][0]
    assert [a.type for a in drain(pipe)] == [T.isolate]                      # no process actions


def test_confirmed_keeps_everything(make):
    pipe, store = make()
    pipe.on_host_features(hf(100, canary_hits=1))
    alert = store.list_alerts()[0]
    pipe.on_action_result(ok(drain(pipe)[0]))
    out = pipe.verdict(alert.alert_id, "confirmed")
    assert out.status == AlertStatus.confirmed
    assert pipe.verdict("missing", "confirmed") is None


def test_verdict_cancels_steps_not_yet_sent(make):
    pipe, store = make()
    pipe.on_host_features(hf(100, canary_hits=1))
    alert = store.list_alerts()[0]
    pipe.on_action_result(ok(drain(pipe)[0]))                                # suspend done, kill queued
    pipe.verdict(alert.alert_id, "false_positive")
    assert {a.type for a in drain(pipe)} == {T.resume}                       # kill was cancelled


def test_failed_action_stops_process_steps(make):
    pipe, store = make()
    pipe.on_host_features(hf(100, canary_hits=1))
    act = drain(pipe)[0]
    pipe.on_action_result(ActionResult(action_id=act.action_id, ok=False,
                                       detail="stale target", finished_at=1.0))
    assert [a.type for a in drain(pipe)] == [T.isolate]                      # skips kill/quarantine


def test_release_host(make):
    pipe, store = make()
    pipe.on_host_features(hf(100, canary_hits=1))
    for _ in range(4):
        pipe.on_action_result(ok(drain(pipe)[0]))
    assert pipe.release_host("victim") == 2                                  # quarantine + isolation
    assert {a.type for a in drain(pipe)} == {T.release_quarantine, T.release_isolation}
    assert store.list_alerts()[0].status == AlertStatus.released


def test_broken_scorer_falls_back_to_rules_with_one_warning(make):
    pipe, store = make(BrokenScorer())
    pipe.on_host_features(hf(100))
    pipe.on_host_features(hf(110))
    assert store.get_score("victim", 100)["ml"] == 0.0
    warnings = [e for e in store._all("SELECT data FROM timeline") if "unavailable" in e["data"]]
    assert len(warnings) == 1


def test_net_features_of_unknown_ip_are_ignored(make):
    pipe, store = make()
    pipe.on_net_features(NetFeatures(host_ip="9.9.9.9", window_start=0, window_end=10, smb_rename_ops=99))
    assert store.list_alerts() == []


def test_network_features_arriving_before_the_host_window_are_used(make):
    pipe, store = make()
    pipe.on_net_features(nf(100, smb_rename_ops=25))
    assert store.list_alerts() == []  # network data is stored until its host window arrives
    assert store.get_net_features("victim", 100)[0].smb_rename_ops == 25
    pipe.on_host_features(hf(100, ext_changes=30, high_entropy_writes=20))
    alerts = store.list_alerts()
    assert len(alerts) == 1 and alerts[0].level == Level.CRITICAL
    assert alerts[0].net_rule_score == 0.6


def test_unknown_action_result_is_rejected(make):
    pipe, _ = make()
    assert pipe.on_action_result(ActionResult(action_id="nope", ok=True, finished_at=1.0)) is False


def test_duplicate_action_result_does_not_advance_or_duplicate_timeline(make):
    pipe, store = make()
    pipe.on_host_features(hf(100, canary_hits=1))
    alert = store.list_alerts()[0]
    suspend = pipe.next_actions("victim")[0]
    result = ok(suspend, 101)
    assert pipe.on_action_result(result) is True
    timeline_count = len(store.list_timeline(alert.alert_id))
    conflicting_replay = ActionResult(action_id=suspend.action_id, ok=False,
                                      detail="late duplicate", finished_at=102)
    assert pipe.on_action_result(conflicting_replay) is True
    assert len(store.list_timeline(alert.alert_id)) == timeline_count
    assert store.get_action(suspend.action_id)["status"] == "done"
    assert [a.type for a in pipe.next_actions("victim")] == [T.kill]


# ---------- fixes: alert timeline and analyst confirmation ----------
def test_alert_timeline_contains_suspicious_events_for_time_to_detect(make, clock):
    from dashboard.metrics import timeline_metrics
    pipe, store = make()
    clock[0] = 112.0
    pipe.on_host_features(hf(100, ext_changes=30, high_entropy_writes=20))
    alert = store.list_alerts()[0]
    events = [e.model_dump(mode="json") for e in store.list_timeline(alert.alert_id)]
    kinds = [e["kind"] for e in events]
    assert "rule_fired" in kinds and "alert_raised" in kinds
    assert all(e["alert_id"] == alert.alert_id for e in events)
    m = timeline_metrics(events)
    assert m["first_suspicious"] == 100.0
    assert m["time_to_detect"] == pytest.approx(12.0)


def test_agent_timeline_event_is_attached_to_the_active_alert(make, clock):
    from common.schemas import TimelineEvent
    pipe, store = make()
    pipe.on_timeline(TimelineEvent(ts=99.0, host_id="victim", kind=TimelineKind.burst, summary="burst"))
    pipe.on_host_features(hf(100, ext_changes=30, high_entropy_writes=20))
    alert = store.list_alerts()[0]
    pipe.on_timeline(TimelineEvent(ts=105.0, host_id="victim", kind=TimelineKind.canary_hit, summary="late"))
    kinds = [e.kind for e in store.list_timeline(alert.alert_id)]
    assert TimelineKind.burst in kinds and TimelineKind.canary_hit in kinds


def test_confirm_mid_ladder_keeps_containing_the_same_alert(make, clock):
    pipe, store = make(FakeScorer(1.0))
    pipe.on_host_features(hf(100, ext_changes=30, high_entropy_writes=20))
    alert = store.list_alerts()[0]
    assert alert.level == Level.HIGH
    (suspend,) = drain(pipe)
    assert suspend.type == T.suspend
    pipe.verdict(alert.alert_id, "confirmed")
    pipe.on_action_result(ok(suspend))
    (kill,) = drain(pipe)
    assert kill.type == T.kill
    assert pipe.hosts()[0]["state"] == "contained"
    pipe.on_host_features(hf(110, ext_changes=30, high_entropy_writes=20))
    assert len(store.list_alerts()) == 1
    assert store.get_alert(alert.alert_id).status == AlertStatus.confirmed


def test_confirmed_medium_alert_is_not_auto_resumed(make, clock):
    pipe, store = make()
    pipe.on_host_features(hf(100, ext_changes=30, high_entropy_writes=20))
    alert = store.list_alerts()[0]
    assert alert.level == Level.MEDIUM
    (suspend,) = drain(pipe)
    pipe.on_action_result(ok(suspend))
    pipe.verdict(alert.alert_id, "confirmed")
    for ws in (110, 120, 130):
        pipe.on_host_features(hf(ws))
    assert drain(pipe) == []
    assert store.get_alert(alert.alert_id).status == AlertStatus.confirmed
