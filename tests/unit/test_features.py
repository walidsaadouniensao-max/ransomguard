"""Unit tests for agent/features.py: fixture events -> exact feature values."""
import os

import pytest

from agent.collector_fs import FileEvent
from agent.features import (Windower, aggregate_procs, build_window, is_ransom_note,
                            shannon_entropy)
from common.schemas import ProcRef

WS = 1765000010.0


def ev(kind, path, dest=None, ts=WS + 1):
    return FileEvent(ts, kind, str(path), str(dest) if dest else None)


def proc(pid, wb, ct=100.0, name="python3", touched=0):
    return ProcRef(pid=pid, create_time=ct, name=name, write_bytes=wb, files_touched=touched)


@pytest.fixture
def files(tmp_path):
    d = tmp_path / "lab" / "docs"
    d.mkdir(parents=True)
    low = d / "notes.txt"
    low.write_bytes(b"hello world " * 500)              # 6000 bytes, low entropy
    high = d / "report.docx.locked"
    high.write_bytes(os.urandom(8192))                  # 8192 bytes, ~8 bits/byte
    skipped = d / "photo.jpg"
    skipped.write_bytes(os.urandom(4096))               # high entropy but skipped ext
    return d, low, high, skipped


def test_entropy_bounds():
    assert shannon_entropy(b"") == 0.0
    assert shannon_entropy(b"aaaa") == 0.0
    assert shannon_entropy(bytes(range(256))) == pytest.approx(8.0)


def test_empty_window():
    hf = build_window([], [], WS, "h1")
    assert (hf.host_id, hf.window_start, hf.window_end) == ("h1", WS, WS + 10)
    assert hf.files_modified == hf.files_created == hf.canary_hits == 0
    assert hf.mean_write_entropy == 0.0 and hf.ransom_note_seen is False and hf.top_procs == []


def test_exact_counts(files):
    d, low, high, skipped = files
    events = [
        ev("modified", low), ev("modified", low), ev("modified", low),    # 3 events, 1 distinct file
        ev("modified", d / "report.docx"),
        ev("moved", d / "report.docx", high),                             # rename + ext change
        ev("created", skipped),
        ev("deleted", d / "old.txt"),
        ev("moved", d / "~WRL1234.tmp", d / "budget.xlsx"),               # Office save: no ext change
        ev("created", d / "README_RESTORE.txt"),
        ev("modified", d / "outside_window.txt", ts=WS + 10),             # next window: ignored
        ev("modified", d / "before_window.txt", ts=WS - 0.1),             # previous window: ignored
    ]
    hf = build_window(events, [], WS)
    assert hf.files_modified == 2
    assert hf.files_created == 2
    assert hf.files_deleted == 1
    assert hf.files_renamed == 2
    assert hf.ext_changes == 1
    assert hf.distinct_dirs == 1
    assert hf.ransom_note_seen is True
    # existing written files: notes.txt 6000 + report.docx.locked 8192 + photo.jpg 4096
    assert hf.bytes_written == 6000 + 8192 + 4096
    # entropy only on notes.txt and report.docx.locked (photo.jpg skipped)
    assert hf.high_entropy_writes == 1
    expected = (shannon_entropy(low.read_bytes()) + shannon_entropy(high.read_bytes())) / 2
    assert hf.mean_write_entropy == pytest.approx(expected, abs=1e-3)


def test_write_new_then_delete_counts_as_ext_change(tmp_path):
    a = tmp_path / "a.docx"
    events = [ev("created", str(a) + ".locked"), ev("deleted", a),
              ev("created", tmp_path / "new.txt")]                        # unrelated create
    assert build_window(events, [], WS).ext_changes == 1


def test_canary_hits_include_renamed_canary(tmp_path):
    c1 = tmp_path / "000_contracts.docx"
    c2 = tmp_path / ".~budget_2026.xlsx"
    events = [ev("modified", c1), ev("modified", c1), ev("moved", c1, str(c1) + ".locked"),
              ev("deleted", c2), ev("modified", tmp_path / "x.txt")]
    hf = build_window(events, [], WS)
    assert hf.canary_hits == 3  # c1, c1.locked, c2


def test_entropy_sample_is_capped_at_20(tmp_path):
    events = []
    for i in range(30):
        p = tmp_path / f"f{i}.bin"
        p.write_bytes(os.urandom(2048))
        events.append(ev("modified", p, ts=WS + i / 10))
    hf = build_window(events, [], WS)
    assert hf.files_modified == 30
    assert hf.high_entropy_writes == 20


def test_top_procs_aggregation():
    samples = [proc(1, 100), proc(2, 5000, touched=3), proc(1, 100), proc(3, 10),
               proc(4, 900), proc(2, 5000, touched=7), proc(1, 50, ct=200.0)]  # pid 1 reused
    top = aggregate_procs(samples)
    assert [(p.pid, p.write_bytes) for p in top] == [(2, 10000), (4, 900), (1, 200)]
    assert top[0].files_touched == 7
    assert samples[1].write_bytes == 5000  # inputs not mutated


def test_ransom_note_names():
    assert is_ransom_note("/x/README_RESTORE.txt")
    assert is_ransom_note("HOW_TO_DECRYPT_FILES.html")
    assert not is_ransom_note("README.md")
    assert not is_ransom_note("README.txt")
    assert not is_ransom_note("restore.py")


def test_windower_emits_every_closed_window(tmp_path):
    w = Windower("h1", start_ts=WS + 3)
    w.add_events([ev("modified", tmp_path / "a", ts=WS + 2), ev("modified", tmp_path / "b", ts=WS + 15)])
    w.add_samples(WS + 5, [proc(1, 10)])
    assert w.flush(WS + 9) == []                    # window not closed yet
    out = w.flush(WS + 31)                          # closes 3 windows
    assert [h.window_start for h in out] == [WS, WS + 10, WS + 20]
    assert [h.files_modified for h in out] == [1, 1, 0]
    assert out[0].top_procs[0].pid == 1 and out[1].top_procs == []


def test_top_procs_use_exact_attribution_when_present(tmp_path):
    from agent.features import Attributed, top_from_attr
    chrome = proc(5, 9_000_000, name="chrome")
    ransim = proc(4242, 0, ct=200.0, name="python3")
    attr = [Attributed(WS + 1, ransim, [f"/lab/f{i}" for i in range(12)]),
            Attributed(WS + 2, ransim, ["/lab/f0", "/lab/f0.locked"]),      # repeats count once
            Attributed(WS + 3, chrome, ["/lab/x"])]
    samples = [chrome, proc(4242, 3000, ct=200.0)]
    top = top_from_attr(attr, samples)
    assert [(p.name, p.files_touched, p.write_bytes) for p in top] == [("python3", 13, 3000),
                                                                        ("chrome", 1, 9_000_000)]
    hf = build_window([], samples, WS, attr=attr + [Attributed(WS + 11, chrome, ["/lab/y"])])
    assert hf.top_procs[0].pid == 4242
    # no audit events in the window: psutil heuristic (top writer)
    assert build_window([], samples, WS, attr=[]).top_procs[0].name == "chrome"


# ---------- rsync: writes .name.XXXXXX, then renames it to name ----------
def rsync_events(folder, names, ts=WS + 1):
    """What watchdog reports for `rsync -a src/ folder/` (recorded with rsync 3.2.7)."""
    out = []
    for n in names:
        dest = os.path.join(str(folder), n)
        tmp = os.path.join(str(folder), "." + n.removeprefix(".") + ".sqGkin")
        out += [ev("created", tmp, ts=ts), ev("modified", tmp, ts=ts), ev("moved", tmp, dest, ts=ts)]
    return out


def test_rsync_backup_is_new_files_not_extension_changes(tmp_path):
    names = [f"doc{i}.docx" for i in range(150)] + ["noext", ".hidden.txt"]
    hf = build_window(rsync_events(tmp_path / "backup", names), [], WS)
    assert hf.ext_changes == 0
    assert hf.files_created == 152
    assert hf.files_modified == 0          # the temp files are new, nothing existing was rewritten
    assert hf.files_renamed == 0


def test_rsync_backup_stays_low_with_the_real_rules():
    from common.config import load_config
    from engine.rules import host_rules
    hf = build_window(rsync_events("/lab/backup", [f"d{i}.docx" for i in range(450)]), [], WS)
    assert host_rules(hf, load_config())[0] == 0.0


def test_ransomware_using_rsync_temp_names_still_counts(tmp_path):
    a, b = tmp_path / "a.docx", tmp_path / "b.docx"
    # encrypted copy written like rsync does, then the original is deleted
    events = rsync_events(tmp_path, ["a.docx.locked"]) + [ev("deleted", a, ts=WS + 2)]
    # the temp name belongs to another file: a plain rename to a new extension
    events += [ev("moved", tmp_path / ".b.docx.sqGkin", str(b) + ".locked", ts=WS + 3)]
    assert build_window(events, [], WS).ext_changes == 2


def test_original_moved_to_an_rsync_name_is_not_a_backup(tmp_path):
    # rename in two steps: the temp file was not written by a copy, it IS the original
    tmp = tmp_path / ".a.docx.locked.sqGkin"
    events = [ev("moved", tmp_path / "a.docx", tmp), ev("moved", tmp, tmp_path / "a.docx.locked", ts=WS + 2)]
    hf = build_window(events, [], WS)
    assert hf.ext_changes >= 1
    assert hf.files_renamed == 2
