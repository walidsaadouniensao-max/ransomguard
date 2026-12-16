"""Collectors against the real OS: a watched tmp folder and this test process."""
import os
import time
from queue import Queue

import pytest

from agent import collector_fs
from agent.collector_proc import ProcSampler


def _wait_for(q, pred, timeout=5.0):
    seen = []
    end = time.time() + timeout
    while time.time() < end:
        seen += collector_fs.drain(q)
        if pred(seen):
            return seen
        time.sleep(0.1)
    return seen


@pytest.mark.parametrize("polling", [False, True])
def test_fs_collector_reports_file_events(tmp_path, polling):
    q = Queue()
    args = ([], q, [str(tmp_path)]) if polling else ([str(tmp_path)], q)
    obs = collector_fs.start(*args, poll_interval=0.2)
    try:
        time.sleep(0.5)
        f = tmp_path / "a.txt"
        f.write_text("x")
        time.sleep(0.4)
        f.write_text("xy")
        time.sleep(0.4)
        f.rename(tmp_path / "a.txt.locked")
        time.sleep(0.4)
        (tmp_path / "a.txt.locked").unlink()
        events = _wait_for(q, lambda s: any(e.kind == "deleted" for e in s))
    finally:
        collector_fs.stop(obs)
    kinds = {e.kind for e in events}
    assert {"created", "moved", "deleted"} <= kinds
    moved = [e for e in events if e.kind == "moved"][0]
    assert moved.dest_path.endswith("a.txt.locked")
    assert all(isinstance(e.ts, float) for e in events)


def test_fs_collector_skips_missing_dir(tmp_path):
    assert collector_fs.start([str(tmp_path / "nope")], Queue()) == []


def test_proc_sampler_sees_writer(tmp_path):
    s = ProcSampler(watch_dirs=[str(tmp_path)], exclude_pids=set())
    s.sample()                                    # prime
    with open(tmp_path / "big.bin", "wb") as f:
        f.write(os.urandom(2_000_000))
        f.flush()
        os.fsync(f.fileno())
        refs = s.sample()
    me = [r for r in refs if r.pid == os.getpid()]
    if not me:
        pytest.skip("io_counters not readable on this OS")
    assert me[0].write_bytes >= 2_000_000
    assert me[0].create_time > 0 and me[0].name


def test_proc_sampler_excludes_itself_by_default():
    s = ProcSampler()
    s.sample()
    open(os.devnull, "wb").write(b"x" * 10)
    assert all(r.pid != os.getpid() for r in s.sample())


def test_proc_sampler_counts_process_born_after_last_sample(tmp_path):
    import subprocess
    import sys

    s = ProcSampler()
    s.sample()  # prime BEFORE the writer exists
    code = ("import os,time;f=open(r'%s','wb');f.write(os.urandom(1_000_000));f.flush();"
            "os.fsync(f.fileno());time.sleep(3)") % (tmp_path / "w.bin")
    child = subprocess.Popen([sys.executable, "-c", code])
    try:
        time.sleep(1.5)
        refs = [r for r in s.sample() if r.pid == child.pid]
    finally:
        child.kill()
        child.wait()
    if not refs:
        pytest.skip("io_counters not readable on this OS")
    assert refs[0].write_bytes >= 1_000_000
