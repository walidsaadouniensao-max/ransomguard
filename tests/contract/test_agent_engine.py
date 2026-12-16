"""Integration B <-> C <-> A: the real agent client talks to the real engine API
(in-process TestClient). Attack window in, actions out, results back."""
import json
import time
from pathlib import Path

from fastapi.testclient import TestClient

from agent.client import EngineClient
from agent.main import Agent
from common.schemas import ActionResult, HostFeatures
from engine.api import create_app

EX = Path(__file__).resolve().parents[2] / "contracts" / "examples"


def test_attack_window_to_actions_and_results(cfg, tmp_path):
    http = TestClient(create_app(cfg, db_path=":memory:", scorer=None))
    client = EngineClient("http://testserver", cfg["engine"]["token"], str(tmp_path / "spool"),
                          http=http, timeout=None)
    done = []

    def executor(action):
        done.append(action.type.value)
        return ActionResult(action_id=action.action_id, ok=True, detail="test",
                            evidence_path="quarantine/x", finished_at=time.time())

    agent_cfg = {"engine": {"poll_seconds": 1},
                 "agent": {"host_id": "victim", "watch_dirs": [], "canary_names": ["000_contracts.docx"]}}
    agent = Agent(agent_cfg, client, executor=executor)

    hf = HostFeatures.model_validate(json.loads((EX / "host_features.json").read_text()) | {"host_id": "victim"})
    assert client.post_host_features(hf) is True
    for _ in range(6):
        agent.poll_once()
    assert done == ["suspend", "kill", "quarantine", "isolate"]
    assert client.spool_size() == 0
    alerts = http.get("/v1/alerts", headers={"X-RG-Token": cfg["engine"]["token"]}).json()
    assert alerts[0]["level"] == "CRITICAL"


def test_wrong_token_is_not_queued(cfg, tmp_path):
    http = TestClient(create_app(cfg, db_path=":memory:", scorer=None))
    client = EngineClient("http://testserver", "wrong", str(tmp_path / "spool"),
                          http=http, timeout=None)
    hf = HostFeatures(host_id="victim", window_start=10.0, window_end=20.0)
    client.post_host_features(hf)
    assert client.spool_size() == 0
    assert client.get_actions("victim") == []
