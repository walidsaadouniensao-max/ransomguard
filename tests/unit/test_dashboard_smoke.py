"""Run every dashboard page against a fake API and check that nothing crashes."""
from pathlib import Path

import pytest

pytest.importorskip("streamlit")
from streamlit.testing.v1 import AppTest  # noqa: E402

APP = str(Path(__file__).resolve().parents[2] / "dashboard" / "app.py")

ALERT = {"alert_id": "a-1", "host_id": "victim", "window_start": 100.0, "risk": 0.93, "level": "CRITICAL",
         "host_rule_score": 0.9, "net_rule_score": 0.8, "ml_score": 0.5, "reasons": ["canary_hits>=1 (got 1)"],
         "target": {"pid": 7, "create_time": 1.0, "name": "python3", "exe": "/usr/bin/python3", "cmdline": [],
                    "username": "v", "write_bytes": 1, "files_touched": 1},
         "status": "open"}


class FakeApi:
    calls = []
    url = "http://engine.test:8000"

    def hosts(self):
        return [{"host_id": "victim", "last_seen": 100.0, "state": "contained", "open_alerts": 1}]

    def scores(self, host_id=None, limit=300):
        return [{"host_id": "victim", "window_start": 100.0 + 10 * i, "risk": 0.1 * i} for i in range(5)]

    def alerts(self, status=None):
        return [ALERT]

    def timeline(self, alert_id):
        return [{"ts": 100.0, "host_id": "victim", "alert_id": "a-1", "kind": "canary_hit", "summary": "c", "data": {}},
                {"ts": 101.0, "host_id": "victim", "alert_id": "a-1", "kind": "alert_raised", "summary": "r", "data": {}}]

    def actions(self, alert_id):
        return [{"action": {"type": "suspend"}, "status": "done",
                 "result": {"ok": True, "detail": "ok", "evidence_path": "/nonexistent/quarantine/a-1"}}]

    def verdict(self, alert_id, verdict):
        FakeApi.calls.append(("verdict", verdict))
        return {"ok": True, "status": verdict}

    def release_host(self, host_id):
        FakeApi.calls.append(("release", host_id))
        return {"ok": True, "actions_queued": 1}

    def status(self):
        return {"ok": True, "server_time": 0.0, "ml": "stub", "separate_analyst_token": False}

    def allowlist(self):
        return [{"key": "/usr/bin/python3::python3 benign.py", "added_at": 1.0}]

    def remove_allowlist(self, key):
        FakeApi.calls.append(("unallow", key))
        return {"ok": True, "key": key}


@pytest.fixture
def fake_api(monkeypatch):
    import dashboard.client as client
    monkeypatch.setattr(client, "Api", FakeApi)
    FakeApi.calls = []


def test_dashboard_package_imports_from_repository_root():
    from dashboard.client import Api
    assert Api.__name__ == "Api"


@pytest.mark.parametrize("page", ["Overview", "Alerts", "Attack timeline", "Evidence"])
def test_every_page_renders(page, fake_api):
    at = AppTest.from_file(APP, default_timeout=20).run()
    at.sidebar.radio[0].set_value(page).run()
    assert not at.exception, [e.value for e in at.exception]


def test_alert_buttons_call_the_api(fake_api):
    at = AppTest.from_file(APP, default_timeout=20).run()
    at.sidebar.radio[0].set_value("Alerts").run()
    assert at.button(key="fp").disabled
    at.checkbox(key="fp_ack").check().run()
    at.button(key="fp").click().run()
    at.checkbox(key="release_ack").check().run()
    at.button(key="release").click().run()
    assert ("verdict", "false_positive") in FakeApi.calls and ("release", "victim") in FakeApi.calls
    assert not at.exception


def test_empty_database_pages_render(monkeypatch):
    class EmptyApi(FakeApi):
        def hosts(self): return []
        def scores(self, host_id=None, limit=300): return []
        def alerts(self, status=None): return []

    import dashboard.client as client
    monkeypatch.setattr(client, "Api", EmptyApi)
    for page in ("Overview", "Alerts", "Attack timeline", "Evidence"):
        at = AppTest.from_file(APP, default_timeout=20).run()
        at.sidebar.radio[0].set_value(page).run()
        assert not at.exception


def test_failed_response_request_shows_error_without_success(monkeypatch):
    class FailedApi(FakeApi):
        def verdict(self, alert_id, verdict):
            raise RuntimeError("engine rejected the request")

    import dashboard.client as client
    monkeypatch.setattr(client, "Api", FailedApi)
    at = AppTest.from_file(APP, default_timeout=20).run()
    at.sidebar.radio[0].set_value("Alerts").run()
    at.button(key="confirm").click().run()
    assert any("engine rejected" in warning.value for warning in at.warning)
    assert not any("confirmed" in item.value for item in at.success)
    assert not at.exception


def test_evidence_page_does_not_open_paths_outside_quarantine(tmp_path, monkeypatch):
    evidence = tmp_path / "private"
    evidence.mkdir()
    (evidence / "secret.txt").write_text("unrelated-private-marker")

    class OutsideEvidenceApi(FakeApi):
        def actions(self, alert_id):
            return [{"action": {"type": "quarantine"}, "status": "done",
                     "result": {"ok": True, "detail": "done", "evidence_path": str(evidence)}}]

    import dashboard.client as client
    monkeypatch.setattr(client, "Api", OutsideEvidenceApi)
    at = AppTest.from_file(APP, default_timeout=20).run()
    at.sidebar.radio[0].set_value("Evidence").run()
    rendered = " ".join(item.value for item in at.get("text"))
    assert "unrelated-private-marker" not in rendered
    assert not at.exception


def test_overview_flags_a_stopped_agent(monkeypatch):
    """The engine says OK, but the last window is from t=100: the agent is not running."""
    class StoppedApi(FakeApi):
        def hosts(self):
            return [{"host_id": "victim", "last_seen": 100.0, "state": "OK", "open_alerts": 0}]

    import dashboard.client as client
    monkeypatch.setattr(client, "Api", StoppedApi)
    at = AppTest.from_file(APP, default_timeout=20).run()
    rendered = " ".join(m.value for m in at.markdown)
    assert "AGENT OFFLINE" in rendered and "agent offline" in rendered
    assert ">OK<" not in rendered
    assert not at.exception


def test_overview_shows_ok_only_for_a_live_agent(monkeypatch):
    import time

    class LiveApi(FakeApi):
        def hosts(self):
            return [{"host_id": "victim", "last_seen": time.time() - 12, "state": "OK", "open_alerts": 0}]

        def alerts(self, status=None):
            return []

    import dashboard.client as client
    monkeypatch.setattr(client, "Api", LiveApi)
    at = AppTest.from_file(APP, default_timeout=20).run()
    rendered = " ".join(m.value for m in at.markdown)
    assert ">OK<" in rendered and "agent online" in rendered
    assert not at.exception


def test_engine_down_shows_a_clear_message(monkeypatch):
    import requests

    class DownApi(FakeApi):
        url = "http://192.168.56.1:8000"

        def hosts(self):
            raise requests.ConnectionError("refused")

    import dashboard.client as client
    monkeypatch.setattr(client, "Api", DownApi)
    at = AppTest.from_file(APP, default_timeout=20).run()
    assert any("not reachable at http://192.168.56.1:8000" in w.value for w in at.warning)
    assert not at.exception


def test_sidebar_says_when_ml_is_off(fake_api):
    at = AppTest.from_file(APP, default_timeout=20).run()
    sidebar = " ".join(m.value for m in at.sidebar.markdown) + " ".join(c.value for c in at.sidebar.caption)
    assert "ML off" in sidebar and "stay at MEDIUM" in sidebar
    assert not at.exception


def test_allowlist_entry_can_be_removed(fake_api):
    at = AppTest.from_file(APP, default_timeout=20).run()
    at.sidebar.radio[0].set_value("Alerts").run()
    remove = [b for b in at.button if b.key and b.key.startswith("allow_rm_")]
    assert len(remove) == 1
    remove[0].click().run()
    assert ("unallow", "/usr/bin/python3::python3 benign.py") in FakeApi.calls
    assert not at.exception
