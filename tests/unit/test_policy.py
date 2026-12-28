from common.schemas import ActionType as T, Alert, Level, ProcRef
from engine import policy
from engine.policy import ActionState as S

TARGET = ProcRef(pid=42, create_time=1.0, name="python3", exe="/usr/bin/python3",
                 cmdline=["python3", "ransim.py"])


def alert(level, target=TARGET):
    return Alert(alert_id="a1", host_id="victim", window_start=0, risk=0.9, level=level, target=target)


def st(a, type_, status):
    act = policy.new_action(type_, a)
    return S(act, status)


def types(actions):
    return [x.type for x in actions]


def test_low_does_nothing():
    assert policy.decide(alert(Level.LOW), []) == []


def test_medium_suspends_once():
    a = alert(Level.MEDIUM)
    assert types(policy.decide(a, [])) == [T.suspend]
    assert policy.decide(a, [st(a, T.suspend, "pending")]) == []
    assert policy.decide(a, [st(a, T.suspend, "done")]) == []


def test_high_ladder_is_sequential():
    a = alert(Level.HIGH)
    states = []
    for expected in (T.suspend, T.kill, T.quarantine):
        nxt = policy.decide(a, states)
        assert types(nxt) == [expected]
        assert policy.decide(a, states + [S(nxt[0], "delivered")]) == []   # waits for the result
        states.append(S(nxt[0], "done"))
    assert policy.decide(a, states) == []


def test_critical_adds_isolate_last():
    a = alert(Level.CRITICAL)
    states = [st(a, T.suspend, "done"), st(a, T.kill, "done"), st(a, T.quarantine, "done")]
    nxt = policy.decide(a, states)
    assert types(nxt) == [T.isolate] and nxt[0].target is None


def test_escalation_continues_the_ladder():
    medium = alert(Level.MEDIUM)
    states = [st(medium, T.suspend, "done")]
    high = alert(Level.HIGH)
    assert types(policy.decide(high, states)) == [T.kill]


def test_failed_process_step_blocks_process_steps_but_not_isolation():
    a = alert(Level.CRITICAL)
    assert policy.decide(a, [st(a, T.suspend, "failed")]) != []        # goes to isolate
    assert types(policy.decide(a, [st(a, T.suspend, "failed")])) == [T.isolate]
    h = alert(Level.HIGH)
    assert policy.decide(h, [st(h, T.suspend, "failed")]) == []


def test_no_target_only_isolates():
    a = alert(Level.CRITICAL, target=None)
    assert types(policy.decide(a, [])) == [T.isolate]
    assert policy.decide(alert(Level.HIGH, target=None), []) == []


def test_allowlisted_target_gets_no_process_actions():
    a = alert(Level.CRITICAL)
    assert types(policy.decide(a, [], allowlisted=True)) == [T.isolate]


def test_resume_after_calm_windows():
    a = alert(Level.MEDIUM)
    states = [st(a, T.suspend, "done")]
    assert policy.maybe_resume(a, states, calm_windows=1) is None
    assert policy.maybe_resume(a, states, calm_windows=2).type == T.resume
    assert policy.maybe_resume(alert(Level.HIGH), states, calm_windows=5) is None
    assert policy.maybe_resume(a, states + [st(a, T.kill, "done")], calm_windows=5) is None


def test_no_auto_resume_after_a_ransom_note():
    # a suspended process is always calm: calm proves nothing when it left a ransom note
    a = alert(Level.MEDIUM).model_copy(update={"reasons": ["ransom_note_seen>=1 (got 1)"]})
    states = [st(a, T.suspend, "done")]
    assert policy.maybe_resume(a, states, calm_windows=5) is None
    assert types(policy.release_actions(a, states)) == [T.resume]          # the analyst still can


def test_release_actions_undo_what_was_done():
    a = alert(Level.CRITICAL)
    states = [st(a, T.suspend, "done"), st(a, T.kill, "done"), st(a, T.quarantine, "done"),
              st(a, T.isolate, "done")]
    assert set(types(policy.release_actions(a, states))) == {T.release_quarantine, T.release_isolation}
    states = [st(a, T.suspend, "done")]
    assert types(policy.release_actions(a, states)) == [T.resume]
    assert policy.release_actions(a, []) == []


def test_target_key():
    assert policy.target_key(None) is None
    assert policy.target_key(TARGET) == "/usr/bin/python3::python3 ransim.py"
