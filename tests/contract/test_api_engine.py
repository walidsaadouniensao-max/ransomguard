"""The real engine API: contract shapes, auth, and one full attack-and-response flow."""
import json
from pathlib import Path

from common.schemas import Action, Alert, TimelineEvent
from engine.api import create_app
from tests.asgi_client import ASGIClient

EX = Path(__file__).resolve().parents[2] / "contracts" / "examples"
H = {"X-RG-Token": "test-token"}


def ex(name):
    return json.loads((EX / f"{name}.json").read_text())


def client(cfg):
    return ASGIClient(create_app(cfg, db_path=":memory:", scorer=None))


def attack_window(**kw):
    d = ex("host_features")
    d["host_id"] = "victim"
    d.update(kw)
    return d


def test_auth_is_required(cfg):
    c = client(cfg)
    assert c.get("/v1/alerts").status_code == 401
    assert c.get("/v1/alerts", headers={"X-RG-Token": "x"}).status_code == 401
    assert c.get("/v1/alerts", headers=H).json() == []


def test_every_protected_route_requires_auth(cfg):
    c = client(cfg)
    calls = [
        c.post("/v1/host-features", json=attack_window()),
        c.post("/v1/net-features", json=ex("net_features")),
        c.post("/v1/timeline", json=[ex("timeline_event")]),
        c.get("/v1/actions?host_id=victim"),
        c.post("/v1/actions/x-0001/result", json=ex("action_result")),
        c.get("/v1/alerts"),
        c.get("/v1/alerts/a-0001/timeline"),
        c.post("/v1/alerts/a-0001/verdict", json=ex("verdict")),
        c.post("/v1/hosts/victim/release"),
        c.get("/v1/hosts"),
        c.get("/v1/scores"),
        c.get("/v1/alerts/a-0001/actions"),
    ]
    assert [r.status_code for r in calls] == [401] * len(calls)


def test_invalid_payload_is_422(cfg):
    c = client(cfg)
    bad = attack_window()
    del bad["host_id"]
    assert c.post("/v1/host-features", json=bad, headers=H).status_code == 422


def test_out_of_range_and_misaligned_features_are_422(cfg):
    c = client(cfg)
    bad_host = attack_window(files_modified=-1)
    assert c.post("/v1/host-features", json=bad_host, headers=H).status_code == 422
    bad_net = ex("net_features") | {"host_ip": "not-an-ip", "dns_nxdomain_ratio": 1.5}
    assert c.post("/v1/net-features", json=bad_net, headers=H).status_code == 422
    off_window = attack_window(window_start=1001, window_end=1011)
    assert c.post("/v1/host-features", json=off_window, headers=H).status_code == 422


def test_full_flow(cfg):
    c = client(cfg)
    assert c.post("/v1/host-features", json=attack_window(), headers=H).status_code == 200

    alerts = c.get("/v1/alerts", headers=H).json()
    alert = Alert.model_validate(alerts[0])
    assert len(alerts) == 1 and alert.level.value == "CRITICAL"

    seen = []
    for _ in range(4):
        actions = c.get("/v1/actions?host_id=victim", headers=H).json()
        assert len(actions) == 1
        action = Action.model_validate(actions[0])
        seen.append(action.type.value)
        result = ex("action_result") | {"action_id": action.action_id, "evidence_path": "quarantine/x"}
        assert c.post(f"/v1/actions/{action.action_id}/result", json=result, headers=H).status_code == 200
    assert seen == ["suspend", "kill", "quarantine", "isolate"]
    assert c.get("/v1/actions?host_id=victim", headers=H).json() == []

    timeline = c.get(f"/v1/alerts/{alert.alert_id}/timeline", headers=H).json()
    kinds = [TimelineEvent.model_validate(e).kind.value for e in timeline]
    assert "alert_raised" in kinds and kinds.count("action_done") == 4

    acts = c.get(f"/v1/alerts/{alert.alert_id}/actions", headers=H).json()
    assert [a["status"] for a in acts] == ["done"] * 4 and acts[0]["result"]["ok"] is True

    hosts = c.get("/v1/hosts", headers=H).json()
    assert hosts[0]["host_id"] == "victim" and hosts[0]["state"] == "isolated"
    assert c.get("/v1/scores?host_id=victim", headers=H).json()[0]["risk"] == 1.0

    r = c.post(f"/v1/alerts/{alert.alert_id}/verdict", json={"verdict": "false_positive"}, headers=H)
    assert r.json()["status"] == "false_positive"
    types = {a["type"] for a in c.get("/v1/actions?host_id=victim", headers=H).json()}
    assert types == {"release_quarantine", "release_isolation"}


def test_net_features_and_timeline_post(cfg):
    c = client(cfg)
    nf = ex("net_features") | {"host_ip": "192.168.56.101"}
    assert c.post("/v1/net-features", json=nf, headers=H).status_code == 200
    ev = ex("timeline_event")
    assert c.post("/v1/timeline", json=[ev], headers=H).json()["count"] == 1


def test_not_found_and_mismatch(cfg):
    c = client(cfg)
    res = ex("action_result")
    assert c.post("/v1/actions/zzz/result", json=res, headers=H).status_code == 422
    assert c.post(f"/v1/actions/{res['action_id']}/result", json=res, headers=H).status_code == 404
    assert c.get("/v1/alerts/zzz/timeline", headers=H).status_code == 404
    assert c.post("/v1/alerts/zzz/verdict", json=ex("verdict"), headers=H).status_code == 404
    assert c.post("/v1/hosts/victim/release", headers=H).json()["actions_queued"] == 0
