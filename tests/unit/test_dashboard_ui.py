"""The HTML pieces of the dashboard: escaping and the status shown for each state."""
from dashboard import ui
from dashboard.metrics import ladder_steps, signals_from_reasons, timeline_metrics


def row(**kw):
    base = {"host_id": "victim", "status": "OK", "agent": "online", "age": 12.0, "ips": ["192.168.56.101"],
            "open_alerts": 0, "clock_offset": None}
    return {**base, **kw}


ALERT = {"alert_id": "a-1", "host_id": "victim", "window_start": 100.0, "risk": 1.0, "level": "CRITICAL",
         "reasons": ["canary_hits>=1 (got 1)"], "status": "contained",
         "target": {"pid": 5120, "name": "python3", "cmdline": ["python3", "ransim.py", "--fast"]}}


def test_values_from_the_vm_are_escaped():
    out = ui.host_list([row(host_id="<img src=x onerror=alert(1)>", ips=['"><script>'])])
    assert "<img" not in out and "<script>" not in out and "&lt;img" in out
    evil = {**ALERT, "host_id": "<b>x</b>", "target": {"pid": 1, "name": "n", "cmdline": ["<script>"]}}
    out = ui.alert_banner(evil, "14:00:00", "1 min ago", {}, ladder_steps("CRITICAL", []))
    assert "<script>" not in out and "<b>x</b>" not in out and "&lt;script&gt;" in out


def test_host_words_and_reasons():
    out = ui.host_list([row(), row(host_id="b", status="AGENT OFFLINE", agent="offline", age=200.0),
                        row(host_id="c", status="NO DATA", agent="never", age=None, ips=[])])
    assert ">Clear<" in out and ">No signal<" in out and ">Never reported<" in out
    assert "No window for 3 min" in out and "Is the agent running?" in out and "No IP in config" in out
    assert 'data-status="AGENT OFFLINE"' in out and "Last window 12 s ago. No open alert." in out


def test_isolated_host_gets_its_tag_and_clock_note():
    out = ui.host_list([row(status="ISOLATED", clock_offset=-30.0)])
    assert "rg-tag is-held is-isolated" in out and ">Isolated<" in out and "behind the engine" in out


def test_host_text_uses_the_engine_receive_time():
    out = ui.host_list([row(age=21.0, received_age=4.0)])
    assert "Last window 4 s ago" in out
    out = ui.host_list([row(status="CONTAINED", agent="offline", age=92.0, received_age=80.0, open_alerts=1)])
    assert "Suspect process stopped. 1 open alert. No window for 80 s." in out and ">Contained<" in out


def test_banner_for_a_contained_attack():
    events = [{"ts": 100.0, "kind": "canary_hit", "data": {}}, {"ts": 112.0, "kind": "alert_raised", "data": {}},
              {"ts": 123.0, "kind": "action_done", "data": {"ok": True, "action_type": "kill"}}]
    steps = ladder_steps("CRITICAL", [
        {"action": {"type": "suspend"}, "status": "done", "result": {"ok": True, "finished_at": 113.4}},
        {"action": {"type": "isolate"}, "status": "failed", "result": {"ok": False, "detail": "x" * 300,
                                                                       "finished_at": 125.0}}], t0=100.0)
    out = ui.alert_banner(ALERT, "03:29:10", "7 min ago", timeline_metrics(events), steps)
    assert "Critical alert, contained" in out and "Suspected ransomware stopped on victim" in out
    assert "python3 ransim.py --fast (pid 5120). Risk 1.00. Opened 03:29:10, 7 min ago." in out
    assert "<b>12.0 s</b><span>to detect</span>" in out and "<b>23.0 s</b><span>to contain</span>" in out
    assert "rg-st is-done" in out and "Done at +13.4 s" in out
    assert "rg-st is-failed" in out and "..." in out and 'title="' + "x" * 300 in out   # full text on hover
    assert out.count("rg-st is-idle") == 2                                            # kill and quarantine


def test_banner_without_target_or_containment():
    alert = {**ALERT, "level": "MEDIUM", "status": "open", "target": None, "risk": 0.45}
    out = ui.alert_banner(alert, "14:00:00", "8 s ago", {}, ladder_steps("MEDIUM", [], has_target=False))
    assert "Medium alert, not contained yet" in out and "Suspicious activity on victim" in out
    assert "network signs only" in out and ">Not yet</b>" in out and "No process to act on" in out
    assert ui.alert_tone(alert) == "warn" and ui.alert_tone({**alert, "status": "released"}) == "mute"


def test_signal_bars_show_value_against_limit():
    rules = {"host": {"ext_changes": {"min": 20}, "canary_hits": {"min": 1}}, "net": {"dns_nxdomain_ratio": {"min": 0.5}}}
    tiles, _ = signals_from_reasons(["canary_hits>=1 (got 1)", "ext_changes>=20 (got 61)"], rules, ml_state="stub")
    out = ui.signal_bars(tiles)
    assert out.count("rg-sig is-hot") == 2 and out.count(", tripped") == 2
    assert '<i class="is-alarm"' in out                         # the canary bar is red
    assert "61 <small>/ 20</small>" in out and "below 50%" in out and "no trained model" in out
    assert "rg-track is-off" in out


def test_signal_bars_without_alert_show_the_limits():
    tiles, _ = signals_from_reasons([], {"host": {"ext_changes": {"min": 20}}})
    out = ui.signal_bars(tiles, has_alert=False)
    assert "trips at 20" in out and "below" not in out and "is-hot" not in out


def test_alert_list_and_chips():
    out = ui.alert_list([ALERT], {"a-1": "03:29:10"})
    assert "Critical, python3" in out and "victim, opened 03:29:10, contained" in out and "Risk 1.00" in out
    out = ui.chips([("ok", "Engine connected", "http://e"), ("time", "Updated 03:36:32", "")])
    assert '<span class="rg-chip is-ok" title="http://e"><i aria-hidden="true"></i>Engine connected' in out
    assert '<span class="rg-chip is-time" title="">Updated 03:36:32</span>' in out      # no dot for the time
