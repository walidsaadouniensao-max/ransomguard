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
        return {"ok": True}

    def release_host(self, host_id):
        FakeApi.calls.append(("release", host_id))
        return {"ok": True, "actions_queued": 1}


@pytest.fixture(autouse=True)
def fake_api(monkeypatch):
    import dashboard.client as client
    monkeypatch.setattr(client, "Api", FakeApi)
    FakeApi.calls = []


@pytest.mark.parametrize("page", ["Overview", "Alerts", "Attack timeline", "Evidence"])
def test_every_page_renders(page):
    at = AppTest.from_file(APP, default_timeout=20).run()
    at.sidebar.radio[0].set_value(page).run()
    assert not at.exception, [e.value for e in at.exception]


def test_alert_buttons_call_the_api():
    at = AppTest.from_file(APP, default_timeout=20).run()
    at.sidebar.radio[0].set_value("Alerts").run()
    at.button(key="fp").click().run()
    at.button(key="release").click().run()
    assert ("verdict", "false_positive") in FakeApi.calls and ("release", "victim") in FakeApi.calls
    assert not at.exception
