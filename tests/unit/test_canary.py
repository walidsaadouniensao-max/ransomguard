import os

import pytest

from agent.canary import event_hits_canary, is_canary, place
from agent.collector_fs import FileEvent

NAMES = [".~budget_2026.xlsx", "000_contracts.docx"]


def test_place_creates_and_is_idempotent(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir(), b.mkdir()
    placed = place([str(a), str(b), str(tmp_path / "missing")], NAMES)
    assert len(placed) == 4
    for p in placed:
        assert is_canary(p, NAMES)
    c = a / "000_contracts.docx"
    before = (c.read_bytes(), c.stat().st_mtime_ns)
    assert place([str(a)], NAMES) == [str(a / n) for n in NAMES]
    assert (c.read_bytes(), c.stat().st_mtime_ns) == before   # not rewritten


def test_place_recreates_deleted_canary(tmp_path):
    place([str(tmp_path)], NAMES)
    (tmp_path / "000_contracts.docx").unlink()
    place([str(tmp_path)], NAMES)
    assert (tmp_path / "000_contracts.docx").is_file()


def test_is_canary():
    assert is_canary("/home/victim/testlab/000_contracts.docx", NAMES)
    assert is_canary("/x/000_contracts.docx.locked", NAMES)
    assert is_canary(".~BUDGET_2026.XLSX", NAMES)
    assert not is_canary("/x/000_contracts.docx.bak_folder/other.txt", NAMES)
    assert not is_canary("/x/1000_contracts.docx", NAMES)
    assert not is_canary(None, NAMES)


def test_event_hits_canary_checks_dest():
    e = FileEvent(1.0, "moved", "/x/tmp123", "/x/000_contracts.docx")
    assert event_hits_canary(e, NAMES)


@pytest.mark.skipif(os.name != "posix" or os.geteuid() != 0, reason="needs root on Linux")
def test_place_gives_canary_to_folder_owner(tmp_path):
    os.chown(tmp_path, 1000, 1000)          # folder of a normal user, agent runs as root
    place([str(tmp_path)], NAMES)
    for n in NAMES:
        st = (tmp_path / n).stat()
        assert (st.st_uid, st.st_gid) == (1000, 1000)
    (tmp_path / NAMES[0]).chmod(0o644)
    os.chown(tmp_path / NAMES[0], 0, 0)     # canary left by an older agent
    place([str(tmp_path)], NAMES)
    assert (tmp_path / NAMES[0]).stat().st_uid == 1000
