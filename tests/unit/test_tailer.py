import os

from netsensor.tailer import LogTailer


def line(ts, name="x"):
    return f'{{"ts": {ts}, "id.orig_h": "1.1.1.1", "action": "SMB::FILE_WRITE", "name": "{name}"}}\n'


def test_reads_only_new_lines_and_waits_for_complete_lines(tmp_path):
    f = tmp_path / "smb_files.log"
    t = LogTailer(str(tmp_path), from_start=True)
    assert t.read_new() == []                              # file does not exist yet
    f.write_text(line(1) + line(2)[:20])                   # second line is incomplete
    ev = t.read_new()
    assert [e["ts"] for e in ev] == [1.0] and ev[0]["_log"] == "smb_files"
    with open(f, "a") as fh:
        fh.write(line(2)[20:])
        fh.write(line(3))
    assert [e["ts"] for e in t.read_new()] == [2.0, 3.0]
    assert t.read_new() == []


def test_default_skips_existing_history(tmp_path):
    f = tmp_path / "conn.log"
    f.write_text(line(1) + line(2))
    t = LogTailer(str(tmp_path))
    assert t.read_new() == []
    with open(f, "a") as fh:
        fh.write(line(3))
    assert [e["ts"] for e in t.read_new()] == [3.0]


def test_follows_rotation(tmp_path):
    f = tmp_path / "dns.log"
    f.write_text(line(1) + line(2))
    t = LogTailer(str(tmp_path), from_start=True)
    assert len(t.read_new()) == 2
    os.rename(f, tmp_path / "dns.1.log")                   # Zeek rotates: new file, new inode
    f.write_text(line(10))
    assert [e["ts"] for e in t.read_new()] == [10.0]


def test_follows_truncation(tmp_path):
    f = tmp_path / "conn.log"
    f.write_text(line(1) + line(2) + line(3))
    t = LogTailer(str(tmp_path), from_start=True)
    assert len(t.read_new()) == 3
    f.write_text(line(9))
    assert [e["ts"] for e in t.read_new()] == [9.0]


def test_file_created_while_running_is_read_from_its_first_line(tmp_path):
    t = LogTailer(str(tmp_path))
    assert t.read_new() == []
    (tmp_path / "smb_files.log").write_text('{"ts": 1, "action": "SMB::FILE_WRITE"}\n')
    assert [e["ts"] for e in t.read_new()] == [1.0]
