"""response/quarantine.py: move + lock + manifest, restore, evidence files, dry-run, idempotency."""
import json
import os
import stat
import subprocess
import sys
import time

import psutil
import pytest

from common.schemas import ProcRef
from response import quarantine
from response.safety import ActionRefused


@pytest.fixture
def qcfg(tmp_path):
    return {"response": {"quarantine_dir": str(tmp_path / "q")}}


@pytest.fixture
def victim(tmp_path):
    script = tmp_path / "lab" / "encrypt_me.py"
    script.parent.mkdir()
    script.write_text("import time\ntime.sleep(120)\n")
    os.chmod(script, 0o750)
    proc = subprocess.Popen([sys.executable, "encrypt_me.py"], cwd=script.parent)  # relative path
    time.sleep(0.3)
    p = psutil.Process(proc.pid)
    ref = ProcRef(pid=p.pid, create_time=p.create_time(), name=p.name(), exe=p.exe(), cmdline=p.cmdline())
    yield proc, script, ref
    if proc.poll() is None:
        proc.kill()
    proc.wait()


def test_quarantine_moves_locks_and_restores(qcfg, victim):
    proc, script, ref = victim
    quarantine.snapshot_process(ref, qcfg)       # taken at suspend time, while alive
    proc.kill()
    proc.wait()
    d = quarantine.quarantine(ref, "alert-1", ["/lab/a.docx"], cfg=qcfg)
    assert not script.exists()
    items = quarantine.active_items(d)
    assert len(items) == 1 and items[0]["original_path"] == str(script.resolve())
    moved = items[0]["quarantined_path"]
    if os.name != "nt":
        assert stat.S_IMODE(os.stat(moved).st_mode) == 0     # locked
    for f in ("process.json", "files_touched.txt", "sha256.txt", "manifest.json"):
        assert (quarantine.Path(d) / f).exists(), f
    assert "script" in (quarantine.Path(d) / "sha256.txt").read_text()
    restored = quarantine.release_quarantine("alert-1", cfg=qcfg)
    assert restored == [str(script.resolve())] and script.exists()
    assert stat.S_IMODE(script.stat().st_mode) == 0o750      # original mode back
    assert quarantine.active_items(d) == []
    assert quarantine.release_quarantine("alert-1", cfg=qcfg) == []   # idempotent


def test_redelivered_quarantine_keeps_the_evidence(qcfg, victim):
    proc, script, ref = victim
    quarantine.snapshot_process(ref, qcfg)
    proc.kill()
    proc.wait()
    d = quarantine.Path(quarantine.quarantine(ref, "alert-2", [], cfg=qcfg))
    hashes = (d / "sha256.txt").read_text()
    quarantine.quarantine(ref, "alert-2", [], cfg=qcfg)     # second delivery
    assert (d / "sha256.txt").read_text() == hashes       # the script hash is not lost
    assert len(quarantine.active_items(d)) == 1
    assert quarantine.read_notes(d) == []                  # no misleading "nothing moved" note


def test_restore_never_overwrites(qcfg, victim):
    proc, script, ref = victim
    quarantine.snapshot_process(ref, qcfg)
    proc.kill()
    proc.wait()
    quarantine.quarantine(ref, "alert-3", [], cfg=qcfg)
    script.write_text("a new file with the same name")
    with pytest.raises(ActionRefused, match="already exists"):
        quarantine.release_quarantine("alert-3", cfg=qcfg)
    assert script.read_text() == "a new file with the same name"


def test_dry_run_moves_nothing(qcfg, victim):
    _, script, ref = victim
    d = quarantine.quarantine(ref, "alert-4", [], cfg=qcfg, dry_run=True)
    assert script.exists() and quarantine.active_items(d) == []
    assert quarantine.read_notes(d)[-1].startswith("DRY-RUN: would move")


def test_interpreter_is_never_quarantined(qcfg, tmp_path):
    me = psutil.Process()
    ref = ProcRef(pid=999999, create_time=0, name="python3", exe=me.exe(), cmdline=["python3", "-c", "pass"])
    d = quarantine.quarantine(ref, "alert-5", [], cfg=qcfg)
    assert quarantine.active_items(d) == []
    assert "inline code" in quarantine.read_notes(d)[-1]
    assert os.path.exists(me.exe())


def test_unsafe_alert_id_is_refused(qcfg):
    for bad in ("../etc", "/tmp/x", "", ".hidden", "a/b"):
        with pytest.raises(ActionRefused):
            quarantine.evidence_dir(bad, qcfg)


def test_snapshot_survives_an_unwritable_quarantine_dir(tmp_path, victim):
    _, _, ref = victim
    blocker = tmp_path / "file"
    blocker.write_text("x")
    snap = quarantine.snapshot_process(ref, {"response": {"quarantine_dir": str(blocker / "q")}})
    assert snap and snap["live"]["cwd"]          # live data kept in memory


def test_snapshot_of_a_dead_process_is_none(qcfg, victim):
    proc, _, ref = victim
    proc.kill()
    proc.wait()
    assert quarantine.snapshot_process(ref, qcfg) is None


def test_read_notes_and_manifest_helpers(tmp_path):
    assert quarantine.read_notes(tmp_path) == [] and quarantine.active_items(tmp_path) == []
    (tmp_path / "notes.txt").write_text("2026-12-20 10:00:00  first\n2026-12-20 10:00:01  second note\n")
    assert quarantine.read_notes(tmp_path) == ["first", "second note"]
    (tmp_path / "manifest.json").write_text(json.dumps({"items": [{"released": True}, {"released": False}]}))
    assert quarantine.active_items(tmp_path) == [{"released": False}]
