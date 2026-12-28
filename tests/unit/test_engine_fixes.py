"""Regression tests for the engine review of 2026-12-21 (one block per finding)."""
import pytest

from common.schemas import (
    ActionResult, ActionType as T, AlertStatus, HostFeatures, Level, ProcRef, TimelineEvent, TimelineKind,
)
from engine.api import create_app
from engine.pipeline import Pipeline, merge_reasons
from engine.store import Store
from tests.asgi_client import ASGIClient

P1 = ProcRef(pid=4242, create_time=1.5, name="python3", exe="/usr/bin/python3",
             cmdline=["python3", "ransim.py"], write_bytes=100, files_touched=50)
P2 = ProcRef(pid=5555, create_time=90.0, name="python3", exe="/usr/bin/python3",
             cmdline=["python3", "/tmp/rg-eval/ransim.py", "--mode", "fast"], write_bytes=100, files_touched=50)
BROWSER = ProcRef(pid=777, create_time=0.5, name="firefox", exe="/usr/lib/firefox/firefox", write_bytes=900)
ATTACK = dict(ext_changes=25, high_entropy_writes=20, ransom_note_seen=True)   # host rules 0.92, risk 0.46
NO_NOTE = dict(ext_changes=25, high_entropy_writes=20, files_modified=120)     # host rules 0.86, risk 0.43
AGENT, ANALYST = {"X-RG-Token": "test-token"}, {"X-RG-Token": "analyst-token"}


def hf(ws, procs=(P1,), **kw):
    return HostFeatures(host_id="victim", window_start=ws, window_end=ws + 10, top_procs=list(procs), **kw)


def ok(a, t):
    return ActionResult(action_id=a.action_id, ok=True, detail="done", finished_at=t)


@pytest.fixture
def env(cfg):
    clock = [105.0]                       # one clock for windows, results and the engine
    store = Store(":memory:")
    return Pipeline(store, cfg, None, now=lambda: clock[0]), store, clock


def run_ladder(pipe, clock, stop_before=None):
    """Run queued steps one by one (1 s each); return the step left in flight, if any."""
    while True:
        acts = pipe.next_actions("victim")
        if not acts:
            return None
        for a in acts:
            if a.type == stop_before:
                return a
            clock[0] += 1
            pipe.on_action_result(ok(a, clock[0]))


def types(store, alert_id):
    return [r["action"].type for r in store.list_action_rows(alert_id)]


# ---------- 1. steps still running at False positive / Release are undone ----------
def test_quarantine_finishing_after_false_positive_is_released(env):
    pipe, store, clock = env
    pipe.on_host_features(hf(100, canary_hits=1))
    alert = store.list_alerts()[0]
    in_flight = run_ladder(pipe, clock, stop_before=T.quarantine)
    pipe.verdict(alert.alert_id, "false_positive")
    pipe.on_action_result(ok(in_flight, clock[0] + 1))      # quarantine finishes after the verdict
    assert types(store, alert.alert_id)[-1] == T.release_quarantine


def test_isolation_finishing_after_release_is_released(env):
    pipe, store, clock = env
    pipe.on_host_features(hf(100, canary_hits=1))
    in_flight = run_ladder(pipe, clock, stop_before=T.isolate)
    pipe.release_host("victim")
    pipe.on_action_result(ok(in_flight, clock[0] + 1))      # isolation finishes after the release
    run_ladder(pipe, clock)
    assert pipe.host_state("victim") != "isolated"
    assert pipe.release_host("victim") == 0                 # nothing left to release


def test_release_frees_a_host_isolated_by_a_closed_alert(env):
    """Data left by the old engine: isolation done, alert already released, no release queued."""
    pipe, store, clock = env
    pipe.on_host_features(hf(100, canary_hits=1))
    run_ladder(pipe, clock)
    alert = store.list_alerts()[0]
    store.set_alert_status(alert.alert_id, AlertStatus.released.value)
    assert pipe.host_state("victim") == "isolated"
    assert pipe.release_host("victim") == 1
    run_ladder(pipe, clock)
    assert pipe.host_state("victim") != "isolated"


def test_release_queues_one_isolation_release_per_host(env):
    pipe, store, clock = env
    pipe.on_host_features(hf(100, canary_hits=1)); run_ladder(pipe, clock)
    pipe.on_host_features(hf(300, procs=(P2,), canary_hits=1)); run_ladder(pipe, clock)
    pipe.release_host("victim")
    releases = [t for a in store.list_alerts() for t in types(store, a.alert_id) if t == T.release_isolation]
    assert releases == [T.release_isolation]


# ---------- 2. a second attacking process gets its own alert ----------
def test_second_process_after_the_first_was_stopped_is_contained(env):
    pipe, store, clock = env
    pipe.on_host_features(hf(100, canary_hits=1))
    run_ladder(pipe, clock)                                 # P1 stopped at ~106
    pipe.on_host_features(hf(140, procs=(P2,), canary_hits=1))
    run_ladder(pipe, clock)
    alerts = store.list_alerts()
    assert len(alerts) == 2 and {a.target.pid for a in alerts} == {4242, 5555}
    p2 = next(a for a in alerts if a.target.pid == 5555)
    assert types(store, p2.alert_id)[:2] == [T.suspend, T.kill]


def test_window_from_before_the_stop_does_not_open_an_alert_for_a_bystander(env):
    """The window in which P1 was stopped still holds P1's writes; its top writer can be a browser."""
    pipe, store, clock = env
    clock[0] = 112.0
    pipe.on_host_features(hf(100, **ATTACK))                # MEDIUM: suspend P1
    run_ladder(pipe, clock)                                 # P1 suspended at 113
    pipe.on_host_features(hf(110, procs=(BROWSER, P1), **ATTACK))
    assert len(store.list_alerts()) == 1 and store.list_alerts()[0].target.pid == 4242


def test_same_process_keeps_one_alert(env):
    pipe, store, clock = env
    pipe.on_host_features(hf(100, canary_hits=1)); run_ladder(pipe, clock)
    pipe.on_host_features(hf(140, canary_hits=1)); run_ladder(pipe, clock)
    assert len(store.list_alerts()) == 1


# ---------- 3. MEDIUM no longer loops: a resumed process that attacks again is HIGH ----------
def test_resumed_process_that_attacks_again_is_killed(env):
    pipe, store, clock = env
    pipe.on_host_features(hf(100, **NO_NOTE)); run_ladder(pipe, clock)
    pipe.on_host_features(hf(110)); pipe.on_host_features(hf(120)); run_ladder(pipe, clock)   # calm: resumed
    first = store.list_alerts()[0]
    assert first.level == Level.MEDIUM and types(store, first.alert_id) == [T.suspend, T.resume]
    pipe.on_host_features(hf(130, **NO_NOTE)); run_ladder(pipe, clock)
    second = store.list_alerts()[0]
    assert second.alert_id != first.alert_id and second.level == Level.HIGH
    assert any("attacked again after being resumed" in r for r in second.reasons)
    assert types(store, second.alert_id) == [T.suspend, T.kill, T.quarantine]


def test_medium_attack_is_not_resumed_again_and_again(env):
    pipe, store, clock = env
    ws = 100
    for _ in range(3):
        pipe.on_host_features(hf(ws, **NO_NOTE)); run_ladder(pipe, clock)
        pipe.on_host_features(hf(ws + 10)); pipe.on_host_features(hf(ws + 20)); run_ladder(pipe, clock)
        ws += 30
    all_types = [t for a in store.list_alerts() for t in types(store, a.alert_id)]
    assert all_types.count(T.resume) == 1 and T.kill in all_types


def test_attack_that_left_a_ransom_note_stays_suspended(env):
    """Lab, 2026-12-27 21:52: the share attack was suspended, resumed after 2 calm windows, and
    encrypted again before it was killed."""
    pipe, store, clock = env
    pipe.on_host_features(hf(100, **ATTACK)); run_ladder(pipe, clock)
    alert = store.list_alerts()[0]
    assert alert.level == Level.MEDIUM
    for ws in range(110, 200, 10):
        pipe.on_host_features(hf(ws)); run_ladder(pipe, clock)
    assert types(store, alert.alert_id) == [T.suspend]
    assert store.get_alert(alert.alert_id).status == AlertStatus.contained
    pipe.verdict(alert.alert_id, "false_positive"); run_ladder(pipe, clock)
    assert types(store, alert.alert_id) == [T.suspend, T.resume]           # the analyst decides


def test_ml_status_is_reported(env, cfg):
    pipe, _, _ = env
    assert pipe.ml_status() == "off"
    stub = type("Stub", (), {"stub": True, "score": lambda self, hf: 0.0})()
    assert Pipeline(Store(":memory:"), cfg, stub).ml_status() == "stub"


# ---------- 4. Confirm after Release / False positive contains again ----------
def test_confirm_after_release_suspends_again(env):
    pipe, store, clock = env
    pipe.on_host_features(hf(100, **ATTACK)); run_ladder(pipe, clock)      # MEDIUM: suspend
    alert = store.list_alerts()[0]
    pipe.release_host("victim"); run_ladder(pipe, clock)                    # resume
    pipe.verdict(alert.alert_id, "confirmed")
    run_ladder(pipe, clock)
    assert types(store, alert.alert_id) == [T.suspend, T.resume, T.suspend]
    assert store.get_alert(alert.alert_id).status == AlertStatus.confirmed


def test_confirm_after_false_positive_drops_unsent_releases_and_the_allowlist(env):
    pipe, store, clock = env
    pipe.on_host_features(hf(100, canary_hits=1)); run_ladder(pipe, clock)
    alert = store.list_alerts()[0]
    pipe.verdict(alert.alert_id, "false_positive")            # queues release_quarantine/isolation
    assert store.list_allowlist()
    pipe.verdict(alert.alert_id, "confirmed")                 # changed their mind before they were sent
    statuses = {r["type"]: r["status"] for r in store.list_action_rows(alert.alert_id)}
    assert statuses["release_quarantine"] == "cancelled" and statuses["release_isolation"] == "cancelled"
    assert store.list_allowlist() == []
    assert pipe.next_actions("victim") == []                  # nothing to redo: nothing was undone


def test_cancelled_steps_do_not_count_as_done(cfg):
    from engine import policy
    from common.schemas import Action, Alert
    alert = Alert(alert_id="a", host_id="h", window_start=0, risk=0.9, level=Level.HIGH, target=P1)
    st = lambda t, s: policy.ActionState(Action(action_id=t.value, alert_id="a", host_id="h", type=t,
                                                target=P1, created_at=0), s)
    nxt = policy.decide(alert, [st(T.suspend, "done"), st(T.kill, "cancelled")])
    assert [a.type for a in nxt] == [T.kill]


# ---------- 5. a false positive keeps the isolation another alert needs ----------
def test_false_positive_on_one_alert_keeps_isolation_of_another(env):
    pipe, store, clock = env
    pipe.on_host_features(hf(100, canary_hits=1)); run_ladder(pipe, clock)
    first = store.list_alerts()[0]
    pipe.verdict(first.alert_id, "confirmed")
    pipe.on_host_features(hf(300, procs=(P2,), canary_hits=1)); run_ladder(pipe, clock)
    second = next(a for a in store.list_alerts() if a.alert_id != first.alert_id)
    pipe.verdict(second.alert_id, "false_positive"); run_ladder(pipe, clock)
    assert T.release_isolation not in types(store, second.alert_id)
    assert pipe.host_state("victim") == "isolated"


# ---------- 6. tokens ----------
def test_empty_token_is_refused(cfg):
    cfg["engine"]["token"] = ""
    with pytest.raises(ValueError):
        create_app(cfg, db_path=":memory:", scorer=None)


def test_agent_token_cannot_use_analyst_routes(cfg):
    cfg["engine"]["analyst_token"] = "analyst-token"
    c = ASGIClient(create_app(cfg, db_path=":memory:", scorer=None))
    window = hf(100, canary_hits=1).model_dump(mode="json")
    assert c.post("/v1/host-features", json=window, headers=AGENT).status_code == 200
    assert c.get("/v1/actions", params={"host_id": "victim"}, headers=AGENT).status_code == 200
    alert_id = c.get("/v1/alerts", headers=ANALYST).json()[0]["alert_id"]
    for call in (lambda h: c.get("/v1/alerts", headers=h),
                 lambda h: c.post(f"/v1/alerts/{alert_id}/verdict", json={"verdict": "false_positive"}, headers=h),
                 lambda h: c.post("/v1/hosts/victim/release", headers=h),
                 lambda h: c.get("/v1/allowlist", headers=h)):
        assert call(AGENT).status_code == 401
    assert c.post(f"/v1/alerts/{alert_id}/verdict", json={"verdict": "confirmed"}, headers=ANALYST).status_code == 200
    assert c.get("/v1/status", headers=ANALYST).json()["separate_analyst_token"] is True


# ---------- 7. the allowlist can be listed and emptied ----------
def test_allowlist_routes(cfg):
    c = ASGIClient(create_app(cfg, db_path=":memory:", scorer=None))
    c.post("/v1/host-features", json=hf(100, canary_hits=1).model_dump(mode="json"), headers=AGENT)
    alert_id = c.get("/v1/alerts", headers=AGENT).json()[0]["alert_id"]
    c.post(f"/v1/alerts/{alert_id}/verdict", json={"verdict": "false_positive"}, headers=AGENT)
    [entry] = c.get("/v1/allowlist", headers=AGENT).json()
    assert entry["key"] == "/usr/bin/python3::python3 ransim.py"
    assert c.request("DELETE", "/v1/allowlist", params={"key": entry["key"]}, headers=AGENT).status_code == 200
    assert c.get("/v1/allowlist", headers=AGENT).json() == []
    assert c.request("DELETE", "/v1/allowlist", params={"key": entry["key"]}, headers=AGENT).status_code == 404


# ---------- 8. reasons stay one per rule ----------
def test_alert_reasons_stay_short(env):
    pipe, store, clock = env
    for i in range(30):
        pipe.on_host_features(hf(100 + 10 * i, canary_hits=1, ext_changes=20 + i))
    reasons = store.list_alerts()[0].reasons
    assert len(reasons) == 2 and "ext_changes>=20 (got 49)" in reasons


def test_merge_reasons_keeps_the_highest_value():
    assert merge_reasons(["a>=1 (got 2)", "ml_score 0.60"], ["a>=1 (got 5)", "ml_score 0.55", "net: b>=3 (got 4)"]) \
        == ["a>=1 (got 5)", "ml_score 0.60", "net: b>=3 (got 4)"]


# ---------- 9. a rejected timeline batch stores nothing ----------
def test_timeline_batch_is_all_or_nothing(cfg, tmp_path):
    import sqlite3
    db = str(tmp_path / "e.db")
    c = ASGIClient(create_app(cfg, db_path=db, scorer=None))
    assert c.get("/v1/alerts", headers=AGENT).json() == []        # opens the database
    good = {"ts": 1.0, "host_id": "victim", "kind": "burst", "summary": "ok"}
    bad = {"ts": 2.0, "host_id": " ", "kind": "burst", "summary": "bad"}
    assert c.post("/v1/timeline", json=[good, bad], headers=AGENT).status_code == 422
    assert sqlite3.connect(db).execute("SELECT COUNT(*) FROM timeline").fetchone()[0] == 0


# ---------- 10. the agent's fast-path suspend shows on the alert timeline ----------
def test_fast_path_action_done_is_linked_to_the_alert(env):
    pipe, store, clock = env
    pipe.on_timeline(TimelineEvent(ts=105, host_id="victim", kind=TimelineKind.canary_hit, summary="canary"))
    pipe.on_timeline(TimelineEvent(ts=106, host_id="victim", kind=TimelineKind.action_done,
                                   summary="fast path suspend",
                                   data={"action_type": "suspend", "ok": True, "fast_path": True}))
    pipe.on_host_features(hf(100, canary_hits=1))
    events = store.list_timeline(store.list_alerts()[0].alert_id)
    assert [e.kind for e in events].count(TimelineKind.action_done) == 1

    from dashboard.metrics import timeline_metrics
    m = timeline_metrics([e.model_dump(mode="json") for e in events])
    assert m["contained_by"] == "suspend" and m["time_to_contain"] is not None


# ---------- 11. hosts carry the engine's receive time ----------
def test_hosts_report_when_the_engine_received_the_last_window(env):
    pipe, store, clock = env
    clock[0] = 5_000.0                                        # VM clock far behind the engine
    pipe.on_host_features(hf(100))
    [h] = pipe.hosts()
    assert h["last_seen"] == 100 and h["last_received"] == 5_000.0
