"""Replay sanitized Zeek-format fixtures through the sensor and real engine API."""
from pathlib import Path
from urllib.parse import urlsplit

from common.schemas import ActionResult, HostFeatures, ProcRef
from engine.api import create_app
from netsensor.net_features import build_window, parse_lines
from tests.asgi_client import ASGIClient

ROOT = Path(__file__).resolve().parents[2]
FIXTURES = ROOT / "tests" / "fixtures" / "zeek"


def test_sanitized_zeek_replay_correlates_in_engine_and_dashboard_api(cfg, monkeypatch):
    """The fixture is replay/test data; this test does not claim live packet capture."""
    cfg["hosts"] = {"victim": {"ips": ["192.168.56.101"], "os": "linux"}}
    class ZeroScorer:
        def score(self, features): return 0.0

    app = create_app(cfg, db_path=":memory:", scorer=ZeroScorer())
    client = ASGIClient(app)
    headers = {"X-RG-Token": cfg["engine"]["token"]}
    ws = 1_765_000_010.0
    app.state.pipeline.now = lambda: ws + 2

    proc = ProcRef(pid=4242, create_time=1_765_000_000.5, name="rg-test-simulator",
                   exe="/tmp/rg-test-simulator", cmdline=["rg-test-simulator", "--safe-fixture"])
    host = HostFeatures(host_id="victim", window_start=ws, window_end=ws + 10,
                        ext_changes=30, high_entropy_writes=20, top_procs=[proc])
    response = client.post("/v1/host-features", json=host.model_dump(mode="json"), headers=headers)
    assert response.status_code == 200

    events = []
    for log in ("smb_files", "dns", "conn"):
        events += parse_lines((FIXTURES / f"{log}.log").read_text().splitlines(), log)
    # Extra synthetic test rows exercise the documented SMB rename threshold.
    for i in range(24):
        events.append({"ts": ws + 1 + i / 10, "id.orig_h": "192.168.56.101",
                       "id.resp_h": "192.168.56.1", "action": "SMB::FILE_RENAME",
                       "name": f"test-{i}.locked", "prev_name": f"test-{i}.txt",
                       "_log": "smb_files"})
    nf = build_window(events, "192.168.56.101", ws)
    response = client.post("/v1/net-features", json=nf.model_dump(mode="json"), headers=headers)
    assert response.status_code == 200

    alerts = client.get("/v1/alerts", headers=headers).json()
    assert len(alerts) == 1 and alerts[0]["level"] == "CRITICAL"
    alert_id = alerts[0]["alert_id"]
    assert len(client.get("/v1/alerts/" + alert_id + "/timeline", headers=headers).json()) >= 3
    assert client.get("/v1/scores?host_id=victim", headers=headers).json()[0]["net_rule"] > 0.5

    # The mock executor reports safe results; no process-control action is run.
    action_types = []
    for _ in range(4):
        actions = client.get("/v1/actions?host_id=victim", headers=headers).json()
        assert len(actions) == 1
        action = actions[0]
        action_types.append(action["type"])
        result = ActionResult(action_id=action["action_id"], ok=True,
                              detail="mock executor: no host action performed", finished_at=ws + 3)
        assert client.post(f"/v1/actions/{action['action_id']}/result",
                           json=result.model_dump(mode="json"), headers=headers).status_code == 200
    assert action_types == ["suspend", "kill", "quarantine", "isolate"]
    assert client.get("/v1/hosts", headers=headers).json()[0]["state"] == "isolated"

    # Exercise the dashboard's real Api client against the same in-process API.
    class Response:
        def __init__(self, response): self._response = response
        def raise_for_status(self): self._response.raise_for_status()
        def json(self): return self._response.json()

    def get(url, headers=None, params=None, timeout=None):
        return Response(client.get(urlsplit(url).path, headers=headers, params=params))

    monkeypatch.setattr("dashboard.client.requests.get", get)
    from dashboard.client import Api
    dashboard_api = Api(cfg)
    assert dashboard_api.alerts()[0]["alert_id"] == alert_id
    assert dashboard_api.hosts()[0]["state"] == "isolated"
    assert len(dashboard_api.actions(alert_id)) == 4

    from streamlit.testing.v1 import AppTest
    monkeypatch.setattr("dashboard.client.Api", lambda: dashboard_api)
    at = AppTest.from_file(str(ROOT / "dashboard" / "app.py"), default_timeout=20).run()
    assert not at.exception
    rendered = " ".join(m.value for m in at.markdown)
    assert 'data-status="ISOLATED"' in rendered and ">Isolated<" in rendered
    at.radio(key="page").set_value("Alerts").run()
    assert not at.exception
    assert any(alert_id in str(frame.value) for frame in at.dataframe)
