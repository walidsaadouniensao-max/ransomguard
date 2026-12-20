"""response/safety.py: what may never be touched, stale targets, and which file to quarantine."""
import os
import subprocess
import sys
import time
from pathlib import Path

import psutil
import pytest

from common.config import ROOT
from common.schemas import ProcRef
from response import safety


def live_ref(proc, **over):
    p = psutil.Process(proc.pid)
    d = dict(pid=p.pid, create_time=p.create_time(), name=p.name(), exe=p.exe(), cmdline=p.cmdline())
    d.update(over)
    return ProcRef(**d)


@pytest.fixture
def sleeper():
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
    time.sleep(0.2)
    yield proc
    if proc.poll() is None:
        proc.kill()
    proc.wait()


def test_a_normal_process_is_allowed(sleeper):
    assert safety.check(live_ref(sleeper), {}) is None


def test_pid_0_and_1_are_never_touched():
    for pid in (0, 1):
        ref = ProcRef(pid=pid, create_time=0, name="init", exe=None, cmdline=[])
        assert safety.check(ref, {}).startswith("refused")
        assert safety.check(ref, {}, release=True).startswith("refused")


def test_the_agent_and_its_ancestors_are_never_touched():
    for pid in safety.own_pids():
        ref = ProcRef(pid=pid, create_time=0, name="x", exe=None, cmdline=[])
        assert safety.check(ref, {}).startswith("refused")


@pytest.mark.parametrize("name", ["sshd", "sshd-session", "systemd-logind", "Xorg", "lsass.exe", "svchost.exe"])
def test_protected_names(sleeper, name):
    assert "protected process" in safety.check(live_ref(sleeper, name=name), {})


def test_config_protected_list_adds_to_the_builtin_one(sleeper):
    cfg = {"response": {"protected_processes": ["my-backup-tool"]}}
    assert "protected" in safety.check(live_ref(sleeper, name="my-backup-tool"), cfg)
    assert "protected" in safety.check(live_ref(sleeper, name="sshd"), {"response": {"protected_processes": []}})


def test_stale_targets(sleeper):
    ref = live_ref(sleeper)
    reused = ref.model_copy(update={"create_time": ref.create_time - 100})
    assert safety.check(reused, {}).startswith("stale target")
    sleeper.kill()
    sleeper.wait()
    assert safety.check(ref, {}).startswith("stale target")
    assert safety.check(ref, {}, require_live=False) is None     # quarantine after the kill


def test_missing_target():
    assert safety.check(None, {}) == "refused: action has no target process"


@pytest.mark.parametrize("name,expected", [
    ("python3", True), ("python3.12", True), ("pythonw.exe", True), ("/usr/bin/python3.12", True),
    ("bash", True), ("powershell.exe", True), ("node", True), ("ransim.py", False), ("evil", False)])
def test_interpreters(name, expected):
    assert safety.is_interpreter(name) is expected


def test_script_from_cmdline(tmp_path):
    s = tmp_path / "evil.py"
    s.write_text("pass")
    assert safety.script_from_cmdline(["python3", "-u", str(s), "--root", "x"], None)[0] == s.resolve()
    assert safety.script_from_cmdline(["python3", "evil.py"], str(tmp_path))[0] == s.resolve()
    assert safety.script_from_cmdline(["python3", "-c", "print(1)"], None)[0] is None
    assert safety.script_from_cmdline(["python3", "-m", "http.server"], None)[0] is None
    assert safety.script_from_cmdline(["pwsh", "-File", str(s)], None)[0] == s.resolve()
    assert safety.script_from_cmdline(["python3", "evil.py"], None)[0] is None   # cwd unknown


def test_quarantine_target_for_an_interpreter_is_the_script(tmp_path):
    s = tmp_path / "evil.py"
    s.write_text("pass")
    ref = ProcRef(pid=5, create_time=0, name="python3", exe="/usr/bin/python3", cmdline=["python3", str(s)])
    assert safety.quarantine_target_path(ref, {})[0] == s.resolve()


@pytest.mark.skipif(os.name == "nt", reason="POSIX system folders")
def test_system_binaries_are_never_quarantined():
    ref = ProcRef(pid=5, create_time=0, name="ls", exe="/bin/ls", cmdline=["/bin/ls"])
    path, why = safety.quarantine_target_path(ref, {})
    assert path is None and "system folder" in why


@pytest.mark.parametrize("folder", ["agent", "response", "simulator"])
def test_ransomguard_code_is_never_quarantined(folder):
    script = next((ROOT / folder).glob("*.py"))
    ref = ProcRef(pid=5, create_time=0, name="python3", exe="/usr/bin/python3",
                  cmdline=["python3", str(script)])
    path, why = safety.quarantine_target_path(ref, {})
    assert path is None and f"own code folder {folder}/" in why


def test_a_copy_of_the_simulator_outside_the_repo_is_quarantined(tmp_path):
    copy = tmp_path / "ransim.py"
    copy.write_text((ROOT / "simulator" / "ransim.py").read_text())
    ref = ProcRef(pid=5, create_time=0, name="python3", exe="/usr/bin/python3", cmdline=["python3", str(copy)])
    assert safety.quarantine_target_path(ref, {}) == (copy.resolve(), "ok")


def test_exe_that_no_longer_exists(tmp_path):
    ref = ProcRef(pid=5, create_time=0, name="evil", exe=str(tmp_path / "gone"), cmdline=[])
    path, why = safety.quarantine_target_path(ref, {})
    assert path is None and "not found" in why and isinstance(why, str)
    assert Path(tmp_path).exists()
