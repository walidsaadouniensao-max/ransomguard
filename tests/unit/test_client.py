"""agent/client.py: delivery, disk retry queue, ordering, polling."""
import json

import pytest

from agent.client import EngineClient
from common.schemas import ActionResult, HostFeatures, TimelineEvent

EXAMPLE_ACTION = {"action_id": "act-1", "alert_id": "a-1", "host_id": "h1", "type": "suspend",
                  "target": None, "created_at": 1.0}


class Resp:
    def __init__(self, code, data=None):
        self.status_code, self._data, self.text = code, data, json.dumps(data)

    def json(self):
        return self._data


class FakeHTTP:
    """Stands in for requests.Session. `up=False` simulates the engine being down."""

    def __init__(self):
        self.up, self.code, self.posts, self.headers = True, 200, [], []

    def post(self, url, json=None, headers=None, timeout=None):
        if not self.up:
            raise ConnectionError("engine down")
        self.posts.append((url, json))
        self.headers.append(headers)
        return Resp(self.code, {"ok": True})

    def get(self, url, params=None, headers=None, timeout=None):
        if not self.up:
            raise ConnectionError("engine down")
        return Resp(200, [EXAMPLE_ACTION])


def hf(i):
    return HostFeatures(host_id="h1", window_start=10.0 * i, window_end=10.0 * i + 10)


@pytest.fixture
def setup(tmp_path):
    http = FakeHTTP()
    return http, EngineClient("http://engine:8000/", "tok", str(tmp_path / "spool"), http=http)


def test_posts_with_token(setup):
    http, c = setup
    assert c.post_host_features(hf(1)) is True
    url, body = http.posts[0]
    assert url == "http://engine:8000/v1/host-features" and body["window_start"] == 10.0
    assert http.headers[0] == {"X-RG-Token": "tok"}


def test_engine_down_queues_then_resends_in_order(setup):
    http, c = setup
    http.up = False
    assert c.post_host_features(hf(1)) is False
    assert c.post_timeline([TimelineEvent(ts=1, host_id="h1", kind="canary_hit", summary="x")]) is False
    assert c.post_host_features(hf(2)) is False
    assert c.spool_size() == 3 and http.posts == []
    http.up = True
    assert c.post_host_features(hf(3)) is True
    assert [u.rsplit("/", 1)[-1] for u, _ in http.posts] == ["host-features", "timeline",
                                                             "host-features", "host-features"]
    assert [b["window_start"] for u, b in http.posts if u.endswith("features")] == [10.0, 20.0, 30.0]
    assert c.spool_size() == 0


def test_queue_survives_restart(setup, tmp_path):
    http, c = setup
    http.up = False
    c.post_host_features(hf(1))
    http.up = True
    c2 = EngineClient("http://engine:8000", "tok", str(tmp_path / "spool"), http=http)
    assert c2.flush() == 1 and c2.spool_size() == 0


def test_4xx_is_not_queued(setup):
    http, c = setup
    http.code = 422
    assert c.post_action_result(ActionResult(action_id="x", ok=True, finished_at=1.0)) is True
    assert c.spool_size() == 0


def test_spool_is_capped(tmp_path):
    http = FakeHTTP()
    http.up = False
    c = EngineClient("http://e", "t", str(tmp_path), max_spool=3, http=http)
    for i in range(5):
        c.post_host_features(hf(i))
    assert [i["body"]["window_start"] for i in c._read_spool()] == [20.0, 30.0, 40.0]


def test_get_actions(setup):
    http, c = setup
    actions = c.get_actions("h1")
    assert actions[0].action_id == "act-1" and actions[0].type.value == "suspend"
    http.up = False
    assert c.get_actions("h1") == []
