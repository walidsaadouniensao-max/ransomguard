"""eval/run_eval.py with a fake API and a fake runner: no engine, no attack is really run."""
import subprocess
import sys
from pathlib import Path

import yaml

from eval import run_eval


class FakeApi:
    def __init__(self, t0):
        self.released = []
        self.t0 = t0

    def alerts(self, host_id):
        return [{"alert_id": "a1", "level": "HIGH", "risk": 0.8, "window_start": self.t0 + 10,
                 "status": "open", "reasons": ["ext_changes"]},
                {"alert_id": "old", "level": "MEDIUM", "risk": 0.5, "window_start": self.t0 - 3600,
                 "status": "open"}]

    def alert_actions(self, alert_id):
        return [{"action": {"type": "kill"}, "status": "done",
                 "result": {"ok": True, "detail": "kill done", "finished_at": self.t0 + 25, "evidence_path": "/q/a1"}}]

    def scores(self, host_id):
        return [{"window_start": self.t0 + 10, "risk": 0.8, "level": "HIGH", "host_rule": 0.6, "net_rule": 0, "ml": 1}]

    def release_host(self, host_id):
        self.released.append(host_id)
        return {"ok": True}


class Clock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        self.t += 1
        return self.t


SPEC = yaml.safe_load(run_eval.DEFAULT_SCENARIOS.read_text())


def test_scenarios_use_a_copy_of_ransim_for_attacks():
    assert all("{ransim}" in a["cmd"] for a in SPEC["attacks"])
    assert "simulator/ransim.py" in SPEC["cleanup_attack"]       # cleanup: the repo's protected copy
    assert all("--root {benign_root}" in b["cmd"] for b in SPEC["benign"] if "benign.py" in b["cmd"])


def test_dry_run_copies_nothing(tmp_path):
    lines = []
    runs = run_eval.run_all(FakeApi(0), SPEC, "victim", attack_root="/home/victim/testlab",
                            benign_root="/home/victim/benignlab", only=["fast", "office"], runs=1,
                            reset="none", dry_run=True, attacker_dir=str(tmp_path / "drop"),
                            clock=Clock(1000), log=lines.append)
    assert runs == [] and not (tmp_path / "drop").exists()
    fast = next(x for x in lines if " fast " in x)
    assert f"python {tmp_path / 'drop'}/ransim-fast-1-" in fast and "--root /home/victim/testlab --mode fast" in fast
    assert any("benign.py --profile office --root /home/victim/benignlab" in x for x in lines)


def test_attack_run_gets_a_fresh_copy_and_a_soft_reset(tmp_path):
    calls = []

    def runner(cmd, timeout):
        calls.append(cmd)
        return 0, False

    clock = Clock(1_800_000_000.0)
    api = FakeApi(1_800_000_000.0)
    runs = run_eval.run_all(api, SPEC, "victim", attack_root=str(tmp_path / "lab"), benign_root="/b",
                            only=["fast"], runs=2, reset="soft", attacker_dir=str(tmp_path / "drop"),
                            runner=runner, clock=clock, sleep=lambda s: None, log=lambda m: None)
    attack_cmds = [c for c in calls if "--mode fast" in c]
    copies = [Path(c.split()[1]) for c in attack_cmds]
    assert len(set(copies)) == 2                                  # one unique copy per run
    for c in copies:
        assert c.parent == tmp_path / "drop" and c.read_bytes() == run_eval.RANSIM.read_bytes()
    assert api.released == ["victim", "victim"]
    assert sum("simulator/ransim.py --root" in c and "--decrypt" in c for c in calls) == 2
    r = runs[0]
    assert r["alerts"][0]["alert_id"] == "a1" and len(r["alerts"]) == 1   # the old alert is outside the run
    assert r["alerts"][0]["actions"][0] == {"type": "kill", "status": "done", "ok": True, "detail": "kill done",
                                            "finished_at": 1_800_000_000.0 + 25, "evidence_path": "/q/a1"}


def test_the_copy_runs_on_its_own(tmp_path):
    copy = run_eval.prepare_attacker(tmp_path / "ransim-test.py")
    r = subprocess.run([sys.executable, copy, "--help"], capture_output=True, text=True, timeout=60)
    assert r.returncode == 0 and "--mode" in r.stdout


def test_count_files(tmp_path):
    (tmp_path / "a.docx.locked").write_text("x")
    (tmp_path / "b.txt").write_text("x")
    (tmp_path / "README_RESTORE.txt").write_text("x")
    (tmp_path / ".ransim_root").write_text("x")
    assert run_eval.count_files(str(tmp_path)) == (1, 2)
    assert run_eval.count_files(str(tmp_path / "missing")) == (None, None)
