"""agent/main.py: window loop, canary fast path, action poll loop (no real engine)."""
import time

import pytest

from agent.collector_fs import FileEvent
from agent.features import Attributed
from agent.main import Agent
from common.schemas import Action, ActionResult, ProcRef

NAMES = [".~budget_2026.xlsx", "000_contracts.docx"]


class FakeClient:
    def __init__(self, tmp_path, actions=()):
        self.spool = tmp_path / "spool" / "spool.jsonl"
        self.url = "http://fake"
        self.features, self.timeline, self.results = [], [], []
        self.actions = list(actions)

    def post_host_features(self, hf):
        self.features.append(hf)

    def post_timeline(self, events):
        self.timeline.extend(events)

    def post_action_result(self, r):
        self.results.append(r)

    def get_actions(self, host_id):
        out, self.actions = self.actions, []
        return out


class FakeSampler:
    def __init__(self):
        self.next = []

    def sample(self):
        out, self.next = self.next, []
        return out


def make_cfg(tmp_path):
    return {"engine": {"poll_seconds": 1},
            "agent": {"host_id": "h1", "watch_dirs": [str(tmp_path / "lab")], "canary_names": NAMES,
                      "skip_entropy_ext": [".zip"], "entropy_threshold": 7.5}}


EVIL = ProcRef(pid=4242, create_time=100.0, name="python3", write_bytes=5_000_000)
NOISE = ProcRef(pid=7, create_time=50.0, name="firefox", write_bytes=1000)


@pytest.fixture
def env(tmp_path):
    (tmp_path / "lab").mkdir()
    calls = []

    def executor(action):
        calls.append(action)
        return ActionResult(action_id=action.action_id, ok=True, detail="done", finished_at=time.time())

    client, sampler = FakeClient(tmp_path), FakeSampler()
    agent = Agent(make_cfg(tmp_path), client, executor=executor, sampler=sampler, attribution="off")
    return agent, client, sampler, calls, tmp_path / "lab"


def test_start_places_canaries(env):
    agent, client, sampler, calls, lab = env
    agent.start()
    try:
        assert all((lab / n).is_file() for n in NAMES)
    finally:
        agent.stop()
        from agent import collector_fs
        collector_fs.stop(agent.observers)


def test_tick_posts_one_window_per_10s(env):
    agent, client, sampler, calls, lab = env
    start = agent.windower.ws
    agent.q.put(FileEvent(start + 1, "modified", str(lab / "a.txt")))
    agent.tick(start + 5)
    assert client.features == []
    agent.tick(start + 11)
    assert client.features == []          # 2 s grace before closing a window
    agent.tick(start + 23)
    assert [h.window_start for h in client.features] == [start, start + 10]
    assert client.features[0].files_modified == 1


def test_canary_fast_path_suspends_top_writer(env):
    agent, client, sampler, calls, lab = env
    now = time.time()
    agent.tick(now, [(now, [ProcRef(pid=7, create_time=50.0, name="uvicorn", write_bytes=900_000)])])  # before the attack: a busy background writer
    agent.q.put(FileEvent(now + 0.5, "moved", str(lab / "000_contracts.docx"),
                          str(lab / "000_contracts.docx.locked")))
    agent.tick(now + 1, [(now + 1, [NOISE])])  # hit seen, culprit not chosen yet
    assert calls == []
    agent.tick(now + 2, [(now + 2, [NOISE, EVIL])])  # 1 s later: the attacker stands out
    assert len(calls) == 1
    act = calls[0]
    assert act.type.value == "suspend" and act.target.pid == 4242 and act.target.create_time == 100.0
    assert [e.kind.value for e in client.timeline] == ["canary_hit", "action_done"]
    # same process again within the cooldown: no second suspend
    agent.q.put(FileEvent(now + 2.5, "deleted", str(lab / ".~budget_2026.xlsx")))
    agent.tick(now + 3, [(now + 3, [EVIL])])
    agent.tick(now + 4)
    assert len(calls) == 1


def test_own_canary_recreation_is_ignored(env):
    agent, client, sampler, calls, lab = env
    agent.recreate_canaries()
    agent.q.put(FileEvent(time.time(), "created", str(lab / "000_contracts.docx")))
    agent.tick(time.time(), [(time.time(), [EVIL])])
    agent.tick(time.time() + 1.5)
    assert calls == [] and client.timeline == []


def test_sampler_thread_feeds_tick(env):
    agent, client, sampler, calls, lab = env
    agent.samples_q.put((agent.windower.ws + 1, [EVIL]))
    agent.tick(agent.windower.ws + 13)
    assert client.features[0].top_procs[0].pid == 4242


def test_canary_culprit_is_first_in_window_top_procs(env):
    agent, client, sampler, calls, lab = env
    ws = agent.windower.ws
    chrome = ProcRef(pid=5, create_time=1.0, name="chrome.exe", write_bytes=200_000)
    agent.tick(ws + 1, [(ws + 1, [chrome.model_copy(update={"write_bytes": 9_000_000})])])
    agent.q.put(FileEvent(ws + 8.5, "modified", str(lab / "000_contracts.docx")))
    agent.tick(ws + 9, [(ws + 9, [chrome])])
    agent.tick(ws + 10.2, [(ws + 10.2, [EVIL])])   # culprit decided after the window ended
    agent.tick(ws + 12.5)
    hf = client.features[0]
    assert hf.window_start == ws and hf.canary_hits == 1
    assert [p.name for p in hf.top_procs][:2] == ["python3", "chrome.exe"]


def test_open_files_beat_raw_volume(env):
    agent, client, sampler, calls, lab = env
    now = time.time()
    busy = ProcRef(pid=7, create_time=50.0, name="journald", write_bytes=9_000_000)
    small = ProcRef(pid=9, create_time=60.0, name="evil", write_bytes=10_000, files_touched=2)
    agent.recent.append((now, [busy, small]))
    assert agent.culprit(now).name == "evil"


def test_new_process_beats_old_bursty_service(env):
    agent, client, sampler, calls, lab = env
    now = time.time()
    service = ProcRef(pid=4356, create_time=now - 36000, name="CrossDeviceService.exe", write_bytes=2_000_000)
    ransim = ProcRef(pid=16200, create_time=now - 1.5, name="python.exe", write_bytes=250_000)
    agent.recent.append((now, [service, ransim]))
    assert agent.culprit(now).name == "python.exe"


def _attr(ts, proc, *paths):
    return Attributed(ts, proc, [str(p) for p in paths])


def test_audit_culprit_is_the_process_that_touched_the_canary(env):
    agent, client, sampler, calls, lab = env
    now = time.time()
    busy = ProcRef(pid=7, create_time=now - 5, name="rsync", write_bytes=50_000_000)  # new AND big
    ransim = ProcRef(pid=4242, create_time=now - 3, name="python3",
                     cmdline=["python3", "simulator/ransim.py", "--mode", "slow"])
    attr = [_attr(now + 0.1, busy, *(lab / f"b{i}.txt" for i in range(50))),
            _attr(now + 0.2, ransim, lab / "000_contracts.docx", lab / "000_contracts.docx.locked")]
    agent.q.put(FileEvent(now + 0.2, "moved", str(lab / "000_contracts.docx"),
                          str(lab / "000_contracts.docx.locked")))
    agent.tick(now + 0.5, [(now + 0.5, [busy])], attr)
    agent.tick(now + 1.6, [], [])
    assert agent.culprit_source == "audit"
    assert calls[0].target.pid == 4242 and calls[0].target.cmdline[1] == "simulator/ransim.py"


def test_audit_top_procs_in_window(env):
    agent, client, sampler, calls, lab = env
    ws = agent.windower.ws
    chrome = ProcRef(pid=5, create_time=1.0, name="chrome", write_bytes=9_000_000)
    ransim = ProcRef(pid=4242, create_time=2.0, name="python3")
    attr = [_attr(ws + 1, ransim, *(lab / f"f{i}.docx" for i in range(20))),
            _attr(ws + 2, chrome, lab / "cache.bin")]
    agent.tick(ws + 3, [(ws + 3, [chrome, ransim.model_copy(update={"write_bytes": 1000})])], attr)
    agent.tick(ws + 12.5, [], [])
    top = client.features[0].top_procs
    assert [(p.name, p.files_touched) for p in top] == [("python3", 20), ("chrome", 1)]
    assert top[0].write_bytes == 1000


def test_without_audit_events_heuristic_is_used(env):
    agent, client, sampler, calls, lab = env
    now = time.time()
    agent.recent.append((now, [EVIL]))
    assert agent.culprit(now).pid == 4242 and agent.culprit_source == "heuristic"


def test_poll_executes_and_reports(env):
    agent, client, sampler, calls, lab = env
    client.actions = [Action(action_id="act-9", alert_id="a-1", host_id="h1", type="kill",
                             target=EVIL, created_at=1.0)]
    results = agent.poll_once()
    assert results[0].ok and client.results[0].action_id == "act-9"
    assert calls[0].type.value == "kill"


def test_release_recreates_canaries(env):
    agent, client, sampler, calls, lab = env
    client.actions = [Action(action_id="r1", alert_id="a-1", host_id="h1", type="release_isolation",
                             created_at=1.0)]
    agent.poll_once()
    assert (lab / "000_contracts.docx").is_file()


def test_dry_run_and_missing_executor(env, tmp_path):
    agent, client, *_ = env
    act = Action(action_id="x", alert_id="a", host_id="h1", type="suspend", target=EVIL, created_at=1.0)
    agent.dry_run = True
    assert agent.run_action(act).ok is False and "dry run" in agent.run_action(act).detail

    def not_ready(action):
        raise NotImplementedError

    agent.dry_run, agent.executor = False, not_ready
    r = agent.run_action(act)
    assert r.ok is False and "not implemented" in r.detail and r.action_id == "x"

    def broken(action):
        raise RuntimeError("boom")

    agent.executor = broken
    assert "boom" in agent.run_action(act).detail
