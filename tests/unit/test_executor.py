"""response/executor.py: dispatch, dry-run, idempotency, evidence and the real Linux backend.

Processes are dummy python children of the test, so no root is needed."""
import json
import subprocess
import sys
import time
import uuid

import psutil
import pytest

from common.schemas import Action, ActionResult, ActionType, ProcRef
from response import executor, quarantine


class FakeBackend:
    """Records calls; suspend/kill really signal the dummy process."""
    __name__ = "fake_backend"
    SUPPORTS_AUTO_RELEASE = True

    def __init__(self):
        self.calls = []

    def suspend(self, p):
        self.calls.append("suspend")
        psutil.Process(p.pid).suspend()

    def resume(self, p):
        self.calls.append("resume")
        psutil.Process(p.pid).resume()

    def kill(self, p):
        self.calls.append("kill")
        psutil.Process(p.pid).kill()

    def isolate(self, ip, port, **kw):
        self.calls.append(("isolate", ip, port, kw))
        return []

    def release_isolation(self, **kw):
        self.calls.append("release_isolation")
        return True


def ref(proc: subprocess.Popen) -> ProcRef:
    p = psutil.Process(proc.pid)
    return ProcRef(pid=p.pid, create_time=p.create_time(), name=p.name(), exe=p.exe(), cmdline=p.cmdline())


def action(kind: ActionType, target=None, alert_id="alert-1") -> Action:
    return Action(action_id=uuid.uuid4().hex, alert_id=alert_id, host_id="victim", type=kind,
                  target=target, created_at=time.time())


@pytest.fixture
def rcfg(tmp_path):
    return {"engine": {"url": "http://192.168.56.1:8000"}, "agent": {"watch_dirs": []},
            "response": {"quarantine_dir": str(tmp_path / "q")}}


@pytest.fixture
def victim(tmp_path):
    script = tmp_path / "evil.py"
    script.write_text("import time\ntime.sleep(120)\n")
    proc = subprocess.Popen([sys.executable, str(script)])
    time.sleep(0.3)
    yield proc, script
    if proc.poll() is None:
        proc.kill()
    proc.wait()


@pytest.fixture(autouse=True)
def _no_env(monkeypatch):
    for k in ("RG_DRY_RUN", "RG_ENABLE_ISOLATION", "RG_ISOLATION_AUTO_RELEASE"):
        monkeypatch.delenv(k, raising=False)


# ---------- dry-run (agreed: ok=false, detail starts with DRY-RUN) ----------
def test_dry_run_never_reports_success(rcfg, victim):
    proc, script = victim
    b = FakeBackend()
    ex = executor.Executor(rcfg, dry_run=True, backend=b)
    t = ref(proc)
    for kind in (ActionType.suspend, ActionType.kill, ActionType.quarantine, ActionType.resume):
        r = ex.execute(action(kind, t))
        assert r.ok is False and r.detail.startswith("DRY-RUN: "), (kind, r.detail)
        assert r.detail.count("DRY-RUN") == 1, r.detail
    assert b.calls == []                      # nothing was done
    assert psutil.Process(proc.pid).status() != psutil.STATUS_STOPPED
    assert script.exists()                    # nothing was moved


def test_dry_run_from_config_and_env(rcfg, monkeypatch):
    rcfg["response"]["dry_run"] = True
    assert executor.Executor(rcfg, backend=FakeBackend()).dry_run is True
    monkeypatch.setenv("RG_DRY_RUN", "0")     # the environment wins over the config
    assert executor.Executor(rcfg, backend=FakeBackend()).dry_run is False


def test_dry_run_refusal_keeps_its_reason(rcfg):
    r = executor.Executor(rcfg, dry_run=True, backend=FakeBackend()).execute(action(ActionType.suspend, None))
    assert not r.ok and r.detail.startswith("DRY-RUN: refused")


# ---------- the ladder ----------
def test_ladder_suspend_kill_quarantine_release(rcfg, victim):
    proc, script = victim
    b = FakeBackend()
    ex = executor.Executor(rcfg, dry_run=False, backend=b)
    t = ref(proc)
    r = ex.execute(action(ActionType.suspend, t))
    assert r.ok and r.detail.startswith("suspend done") and r.evidence_path
    assert ex.execute(action(ActionType.suspend, t)).ok          # idempotent
    assert ex.execute(action(ActionType.kill, t)).ok
    proc.wait(timeout=5)
    r = ex.execute(action(ActionType.kill, t))                    # redelivered kill
    assert not r.ok and r.detail.startswith("stale target")
    r = ex.execute(action(ActionType.quarantine, t))
    assert r.ok and r.detail.startswith("evidence saved and file moved+locked"), r.detail
    assert not script.exists()
    r = ex.execute(action(ActionType.quarantine, t))              # redelivered quarantine
    assert r.ok and "already quarantined" in r.detail, r.detail
    r = ex.execute(action(ActionType.release_quarantine))
    assert r.ok and r.detail == "restored 1 file(s)" and script.exists()
    assert b.calls == ["suspend", "suspend", "kill"]


def test_evidence_is_taken_while_the_process_is_alive(rcfg, victim):
    proc, _ = victim
    ex = executor.Executor(rcfg, dry_run=False, backend=FakeBackend())
    r = ex.execute(action(ActionType.suspend, ref(proc)))
    data = json.loads((quarantine.evidence_dir("alert-1", rcfg) / "process.json").read_text())
    assert r.evidence_path and data["live_data_available"] and data["live"]["cwd"]


def test_evidence_failure_does_not_block_containment(tmp_path, victim):
    proc, _ = victim
    blocker = tmp_path / "a-file"
    blocker.write_text("x")                   # quarantine_dir below a FILE: every write fails
    cfg = {"agent": {"watch_dirs": []}, "response": {"quarantine_dir": str(blocker / "q")}}
    b = FakeBackend()
    r = executor.Executor(cfg, dry_run=False, backend=b).execute(action(ActionType.suspend, ref(proc)))
    assert r.ok and b.calls == ["suspend"], r.detail
    assert "evidence failed" in r.detail and r.evidence_path is None
    assert psutil.Process(proc.pid).status() == psutil.STATUS_STOPPED


def test_suspend_happens_before_hashing(rcfg, victim, monkeypatch):
    proc, _ = victim
    order = []
    b = FakeBackend()
    real_suspend = b.suspend
    monkeypatch.setattr(b, "suspend", lambda p: (order.append("suspend"), real_suspend(p)))
    real_write = quarantine.write_evidence
    monkeypatch.setattr(quarantine, "write_evidence",
                        lambda *a, **k: (order.append("evidence"), real_write(*a, **k))[1])
    assert executor.Executor(rcfg, dry_run=False, backend=b).execute(action(ActionType.suspend, ref(proc))).ok
    assert order == ["suspend", "evidence"]


def test_refusals(rcfg):
    ex = executor.Executor(rcfg, dry_run=False, backend=FakeBackend())
    me = psutil.Process()
    own = ProcRef(pid=me.pid, create_time=me.create_time(), name="python", exe=None, cmdline=[])
    assert ex.execute(action(ActionType.kill, own)).detail.startswith("refused")
    pid1 = ProcRef(pid=1, create_time=0, name="systemd", exe=None, cmdline=[])
    assert ex.execute(action(ActionType.kill, pid1)).detail.startswith("refused")
    assert not ex.execute(action(ActionType.suspend, None)).ok


def test_unsafe_alert_id_is_refused(rcfg, victim):
    r = executor.Executor(rcfg, dry_run=False, backend=FakeBackend()).execute(
        action(ActionType.release_quarantine, alert_id="../../etc"))
    assert not r.ok and "unsafe alert_id" in r.detail


def test_execute_never_raises(rcfg, victim):
    class Broken(FakeBackend):
        def suspend(self, p):
            raise RuntimeError("boom")
    proc, _ = victim
    r = executor.Executor(rcfg, dry_run=False, backend=Broken()).execute(action(ActionType.suspend, ref(proc)))
    assert not r.ok and r.detail == "RuntimeError: boom"
    ActionResult.model_validate(r.model_dump(mode="json"))


@pytest.mark.skipif(sys.platform.startswith("win"), reason="Linux backend")
def test_real_linux_backend(rcfg, victim):
    proc, script = victim
    ex = executor.Executor(rcfg, dry_run=False)      # default backend: response.actions_linux
    assert ex.backend.__name__ == "response.actions_linux"
    t = ref(proc)
    assert ex.execute(action(ActionType.suspend, t)).ok
    assert psutil.Process(proc.pid).status() == psutil.STATUS_STOPPED
    assert ex.execute(action(ActionType.resume, t)).ok
    assert psutil.Process(proc.pid).status() != psutil.STATUS_STOPPED
    assert ex.execute(action(ActionType.kill, t)).ok
    assert proc.wait(timeout=5) is not None


# ---------- isolation ----------
def test_isolation_is_off_unless_enabled(rcfg):
    b = FakeBackend()
    r = executor.Executor(rcfg, dry_run=False, backend=b).execute(action(ActionType.isolate))
    assert not r.ok and "isolation disabled" in r.detail and b.calls == []


def test_isolation_passes_both_allow_lists_and_the_timer(rcfg, monkeypatch):
    monkeypatch.setenv("RG_ENABLE_ISOLATION", "1")
    rcfg["response"].update(isolation_admin_allow=["192.168.56.1:22"], isolation_allow_out=["192.168.56.1:445"])
    b = FakeBackend()
    ex = executor.Executor(rcfg, dry_run=False, backend=b)
    r = ex.execute(action(ActionType.isolate))
    assert r.ok, r.detail
    assert b.calls == [("isolate", "192.168.56.1", 8000, {"admin_allow": ["192.168.56.1:22"],
                                                           "allow_out": ["192.168.56.1:445"],
                                                           "auto_release_seconds": 30})]
    assert r.detail == ("isolated except engine 192.168.56.1:8000, in 192.168.56.1:22, "
                        "out 192.168.56.1:445, auto-release in 30s")
    assert ex.execute(action(ActionType.release_isolation)).detail == "isolation released"


def test_isolation_without_timer_support(rcfg, monkeypatch):
    monkeypatch.setenv("RG_ENABLE_ISOLATION", "1")
    b = FakeBackend()
    b.SUPPORTS_AUTO_RELEASE = False          # like actions_windows
    r = executor.Executor(rcfg, dry_run=False, backend=b).execute(action(ActionType.isolate))
    assert r.ok and b.calls[0][3]["auto_release_seconds"] == 0
    assert r.detail.endswith("NO auto-release (not supported on this OS)")


def test_isolation_refusals(rcfg, monkeypatch):
    monkeypatch.setenv("RG_ENABLE_ISOLATION", "1")
    b = FakeBackend()
    loop = dict(rcfg, engine={"url": "http://127.0.0.1:8000"})
    assert "loopback" in executor.Executor(loop, dry_run=False, backend=b).execute(action(ActionType.isolate)).detail
    rcfg["response"]["isolation_allow_out"] = ["192.168.56.1"]          # no port
    r = executor.Executor(rcfg, dry_run=False, backend=b).execute(action(ActionType.isolate))
    assert not r.ok and r.detail.startswith("ValueError") and b.calls == []


def test_isolation_dry_run(rcfg, monkeypatch):
    monkeypatch.setenv("RG_ENABLE_ISOLATION", "1")
    b = FakeBackend()
    r = executor.Executor(rcfg, dry_run=True, backend=b).execute(action(ActionType.isolate))
    assert not r.ok and r.detail.startswith("DRY-RUN: would isolate except engine 192.168.56.1:8000")
    assert b.calls == []
