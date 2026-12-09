"""The engine API stub answers every C10 route with schema-valid data."""
import json
from pathlib import Path

from fastapi.testclient import TestClient

from common.config import load_config
from engine.stub_api import app

client = TestClient(app)
EX = Path(__file__).resolve().parents[2] / "contracts" / "examples"
H = {"X-RG-Token": load_config()["engine"]["token"]}


def ex(name):
    return json.loads((EX / f"{name}.json").read_text())


def test_requires_token():
    assert client.get("/v1/alerts").status_code == 401
    assert client.get("/v1/alerts", headers={"X-RG-Token": "wrong"}).status_code == 401


def test_post_features_and_timeline():
    assert client.post("/v1/host-features", json=ex("host_features"), headers=H).status_code == 200
    assert client.post("/v1/net-features", json=ex("net_features"), headers=H).status_code == 200
    r = client.post("/v1/timeline", json=[ex("timeline_event")], headers=H)
    assert r.json()["count"] == 1


def test_actions_flow():
    assert client.get("/v1/actions?host_id=victim-ubuntu", headers=H).json() == []
    demo = client.get("/v1/actions?host_id=victim-ubuntu&demo=1", headers=H).json()
    assert demo[0]["type"] == "suspend"
    r = client.post("/v1/actions/x-0001/result", json=ex("action_result"), headers=H)
    assert r.status_code == 200


def test_alerts_verdict_release():
    assert client.get("/v1/alerts", headers=H).json()[0]["alert_id"] == "a-0001"
    assert client.get("/v1/alerts/a-0001/timeline", headers=H).status_code == 200
    r = client.post("/v1/alerts/a-0001/verdict", json=ex("verdict"), headers=H)
    assert r.json()["verdict"] == "false_positive"
    assert client.post("/v1/hosts/victim-ubuntu/release", headers=H).status_code == 200


def test_rejects_invalid_payload():
    bad = ex("host_features")
    del bad["host_id"]
    assert client.post("/v1/host-features", json=bad, headers=H).status_code == 422
