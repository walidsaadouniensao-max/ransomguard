"""agent/collector_attr.py: auditd log parsing, log following, rules, pid resolution.
The live test at the end only runs on Linux as root with auditd running."""
import os
import subprocess
import sys
import time

import pytest

from agent import collector_attr as ca
from agent.collector_attr import AttrEvent, AuditAttributor, AuditParser, LogFollower, Resolver

GS = "\x1d"  # separator auditd puts before the ENRICHED fields
KEY = "ransomguard"


def syscall(serial, name, pid=4242, key=KEY, success="yes", ts="1765000012.345", num="257"):
    return (f'type=SYSCALL msg=audit({ts}:{serial}): arch=c000003e syscall={num} success={success} '
            f'exit=3 items=2 ppid=1500 pid={pid} auid=1000 uid=1000 gid=1000 euid=1000 tty=pts0 '
            f'ses=3 comm="python3" exe="/usr/bin/python3.12" key="{key}"{GS}ARCH=x86_64 '
            f'SYSCALL={name} AUID="victim" UID="victim"')


def path(serial, item, name, nametype, ts="1765000012.345"):
    return (f'type=PATH msg=audit({ts}:{serial}): item={item} name={name} inode=12 dev=08:02 '
            f'mode=0100644 ouid=1000 ogid=1000 rdev=00:00 nametype={nametype} cap_fp=0{GS}OUID="victim"')


def cwd(serial, d, ts="1765000012.345"):
    return f'type=CWD msg=audit({ts}:{serial}): cwd="{d}"'


def title(serial, args, ts="1765000012.345"):
    hexed = "\0".join(args).encode().hex().upper()
    return f"type=PROCTITLE msg=audit({ts}:{serial}): proctitle={hexed}"


def rename_event(serial, old, new, **kw):
    return [syscall(serial, "rename", num="82", **kw), cwd(serial, "/home/victim/ransomguard"),
            path(serial, 0, '"/home/victim/testlab/docs/"', "PARENT"),
            path(serial, 1, '"/home/victim/testlab/docs/"', "PARENT"),
            path(serial, 2, f'"{old}"', "DELETE"), path(serial, 3, f'"{new}"', "CREATE"),
            title(serial, ["python3", "simulator/ransim.py", "--mode", "slow"])]


def feed_all(lines, key=KEY):
    p = AuditParser(key)
    return p.feed(lines) + p.flush(force=True)


def test_rename_event_gives_exact_process_and_both_paths():
    ev, = feed_all(rename_event(10, "/home/victim/testlab/docs/a.docx", "/home/victim/testlab/docs/a.docx.locked"))
    assert ev.pid == 4242 and ev.ppid == 1500 and ev.uid == 1000
    assert ev.comm == "python3" and ev.exe == "/usr/bin/python3.12"
    assert ev.syscall == "rename"
    assert ev.paths == ["/home/victim/testlab/docs/a.docx", "/home/victim/testlab/docs/a.docx.locked"]
    assert ev.cmdline == ["python3", "simulator/ransim.py", "--mode", "slow"]
    assert ev.ts == pytest.approx(1765000012.345)


def test_relative_and_hex_encoded_names():
    hex_name = "my report.docx".encode().hex().upper()  # names with spaces are hex-encoded
    lines = [syscall(11, "openat"), cwd(11, "/home/victim/testlab/docs"),
             path(11, 0, '"/home/victim/testlab/docs/"', "PARENT"), path(11, 1, hex_name, "CREATE")]
    ev, = feed_all(lines)
    assert ev.paths == ["/home/victim/testlab/docs/my report.docx"]


def test_other_keys_failed_calls_and_parent_only_events_are_ignored():
    lines = ([syscall(1, "openat", key="other"), path(1, 0, '"/x/a"', "NORMAL")]
             + [syscall(2, "openat", success="no"), path(2, 0, '"/x/b"', "NORMAL")]
             + [syscall(3, "openat"), path(3, 0, '"/x/"', "PARENT")]
             + ['type=CONFIG_CHANGE msg=audit(1765000012.1:4): op=add_rule key="ransomguard" res=1'])
    assert feed_all(lines) == []


def test_raw_log_format_maps_syscall_numbers():
    line = syscall(5, "unlink", num="87").split(GS)[0]
    ev, = feed_all([line, path(5, 0, '"/x/a.txt"', "DELETE")])
    assert ev.syscall == "unlink"


def test_event_completes_on_next_serial_or_after_settle():
    now = [100.0]
    p = AuditParser(KEY, settle=0.3, clock=lambda: now[0])
    first = rename_event(20, "/l/a", "/l/a.locked")
    assert p.feed(first) == []                       # may still get more records
    out = p.feed(rename_event(21, "/l/b", "/l/b.locked"))
    assert [e.paths[0] for e in out] == ["/l/a"]     # 20 done when 21 starts
    assert p.flush() == []                           # 21 too fresh
    now[0] += 0.5
    assert [e.paths[0] for e in p.flush()] == ["/l/b"]


def test_eoe_record_completes_event():
    p = AuditParser(KEY)
    out = p.feed(rename_event(30, "/l/a", "/l/a.locked") + ['type=EOE msg=audit(1765000012.345:30): '])
    assert len(out) == 1


@pytest.mark.skipif(os.name == "nt", reason="Windows cannot rename a file that is open")
def test_follower_reads_new_lines_keeps_partial_and_survives_rotation(tmp_path):
    log = tmp_path / "audit.log"
    log.write_text("old line before start\n")
    f = LogFollower(str(log), from_end=True)
    with open(log, "a") as w:
        w.write("one\ntw")
    assert f.read_lines() == ["one"]
    with open(log, "a") as w:
        w.write("o\n")
    assert f.read_lines() == ["two"]
    with open(log, "a") as w:
        w.write("last of old file\n")
    os.rename(log, tmp_path / "audit.log.1")          # logrotate
    log.write_text("first of new file\n")
    assert f.read_lines() == ["last of old file", "first of new file"]
    f.close()


def test_attributor_rules_poll_and_exclusion(tmp_path):
    lab = tmp_path / "lab"
    lab.mkdir()
    log = tmp_path / "audit.log"
    log.write_text("")
    calls = []
    attr = AuditAttributor([str(lab), str(tmp_path / "missing")], log_path=str(log), exclude_pids={999},
                           run=lambda args: (calls.append(args) or (0, "")))
    attr.start()
    assert calls == [["-w", str(lab), "-p", "wa", "-k", KEY]]
    with open(log, "a") as w:
        w.write("\n".join(rename_event(40, f"{lab}/a", f"{lab}/a.locked")
                          + rename_event(41, f"{lab}/canary", f"{lab}/canary.x", pid=999)) + "\n")
    time.sleep(0.35)
    events = attr.poll()
    assert [e.pid for e in events] == [4242]           # the agent's own pid is excluded
    attr.stop()
    assert calls[-1] == ["-W", str(lab), "-p", "wa", "-k", KEY]


def test_rule_that_already_exists_is_fine(tmp_path):
    (tmp_path / "lab").mkdir()
    (tmp_path / "audit.log").write_text("")
    attr = AuditAttributor([str(tmp_path / "lab")], log_path=str(tmp_path / "audit.log"),
                           run=lambda args: (1, "Error sending add rule data request (Rule exists)"))
    attr.start()
    assert attr.ruled == [str(tmp_path / "lab")]


def test_available_explains_why_not(monkeypatch, tmp_path):
    if os.name != "posix":
        assert ca.available() == "not Linux"
        return
    monkeypatch.setattr(ca, "sys_is_linux", lambda: True)
    monkeypatch.setattr(os, "geteuid", lambda: 1000)
    assert ca.available() == "not running as root"
    monkeypatch.setattr(os, "geteuid", lambda: 0)
    monkeypatch.setattr(ca.shutil, "which", lambda _: "/sbin/auditctl")
    assert "not found" in ca.available(str(tmp_path / "nope.log"))


def ev(pid, ts=None, comm="python3", cmdline=("python3", "x.py")):
    return AttrEvent(ts or time.time(), pid, 1, 0, comm, "/usr/bin/python3", list(cmdline), "openat", ["/l/a"])


def test_resolver_live_process_gets_real_identity():
    import psutil
    r = Resolver().resolve(ev(os.getpid()))
    assert r.pid == os.getpid() and r.create_time == pytest.approx(psutil.Process().create_time())
    assert r.name


def test_resolver_dead_process_uses_sampler_cache_then_audit_data():
    from common.schemas import ProcRef
    child = subprocess.Popen([sys.executable, "-c", "pass"])
    child.wait()
    cached = ProcRef(pid=child.pid, create_time=123.0, name="python3", cmdline=["python3", "ransim.py"])
    assert Resolver(known=lambda pid: cached).resolve(ev(child.pid)).create_time == 123.0
    r = Resolver().resolve(ev(child.pid, comm="ransim", cmdline=("python3", "simulator/ransim.py")))
    assert (r.create_time, r.name, r.cmdline[1]) == (0.0, "ransim", "simulator/ransim.py")


@pytest.mark.skipif(ca.available() is not None, reason=f"auditd not usable here: {ca.available()}")
def test_live_auditd_sees_the_real_writer(tmp_path):
    lab = tmp_path / "lab"
    lab.mkdir()
    attr = AuditAttributor([str(lab)])
    attr.start()
    try:
        code = ("import os,sys;d=sys.argv[1];open(d+'/a.docx','wb').write(b'x');"
                "os.rename(d+'/a.docx',d+'/a.docx.locked')")
        child = subprocess.Popen([sys.executable, "-c", code, str(lab)])
        child.wait()
        events = []
        for _ in range(20):
            time.sleep(0.2)
            events += attr.poll()
            if any(e.syscall == "rename" for e in events):
                break
    finally:
        attr.stop()
    mine = [e for e in events if e.pid == child.pid]
    assert any(str(lab / "a.docx.locked") in e.paths for e in mine)
    assert all(e.pid == child.pid for e in events)


def test_daemon_check_reports_stopped_auditd(monkeypatch):
    monkeypatch.setattr(ca, "_auditctl", lambda args: (0, "enabled 0\nfailure 1\npid 0\n"))
    assert "not running" in ca._daemon_problem()


def test_daemon_check_reports_disabled_auditing(monkeypatch):
    monkeypatch.setattr(ca, "_auditctl", lambda args: (0, "enabled 0\npid 812\n"))
    assert "disabled" in ca._daemon_problem()


def test_daemon_check_ok_when_running(monkeypatch):
    monkeypatch.setattr(ca, "_auditctl", lambda args: (0, "enabled 1\nfailure 1\npid 812\n"))
    assert ca._daemon_problem() is None
