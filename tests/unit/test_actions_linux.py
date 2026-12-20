"""response/actions_linux.py: the nft ruleset, the auto-release timer and release.

Every test uses a fake runner, except the last one, which runs real nft inside a throwaway
network namespace (root only; skipped elsewhere, including CI)."""
import os
import shutil
import subprocess
import sys
from types import SimpleNamespace

import pytest

from response import actions_linux as al


class FakeRunner:
    def __init__(self, fail=()):
        self.calls, self.fail = [], set(fail)

    def __call__(self, cmd, stdin=None):
        self.calls.append((cmd, stdin))
        rc = 1 if any(word in cmd for word in self.fail) else 0
        return SimpleNamespace(returncode=rc, stdout="", stderr="boom" if rc else "")

    def cmds(self):
        return [c for c, _ in self.calls]


def test_ruleset_keeps_engine_ssh_and_smb_open():
    rs = al.build_ruleset("192.168.56.1", 8000, admin_allow=["192.168.56.1:22"],
                          allow_out=["192.168.56.1:445"])
    inp, out = rs.split("chain output")
    assert "policy drop" in inp and "policy drop" in out
    assert 'iifname "lo" accept' in inp and 'oifname "lo" accept' in out
    # engine: the agent connects to it
    assert "ip daddr 192.168.56.1 tcp dport 8000 accept" in out
    assert "ip saddr 192.168.56.1 tcp sport 8000 accept" in inp
    # SSH: the admin connects to the VM's port 22
    assert "ip saddr 192.168.56.1 tcp dport 22 accept" in inp
    assert "ip daddr 192.168.56.1 tcp sport 22 accept" in out
    # SMB share: the VM connects to the server's port 445 (outbound)
    assert "ip daddr 192.168.56.1 tcp dport 445 accept" in out
    assert "ip saddr 192.168.56.1 tcp sport 445 accept" in inp
    assert rs.startswith("add table inet ransomguard\ndelete table inet ransomguard\n")


def test_ruleset_ipv6_and_bad_input():
    assert "ip6 daddr fd00::2 tcp dport 445 accept" in al.build_ruleset("fd00::1", 8000, allow_out=["[fd00::2]:445"])
    for bad in (dict(engine_ip="not-an-ip", engine_port=8000), dict(engine_ip="10.0.0.1", engine_port=0)):
        with pytest.raises(ValueError):
            al.build_ruleset(**bad)
    for entry in ("10.0.0.1", "10.0.0.1:99999", "evil;rm -rf /:22", ":22"):
        with pytest.raises(ValueError):
            al.build_ruleset("10.0.0.1", 8000, allow_out=[entry])


def test_isolate_with_systemd_timer():
    run = FakeRunner()
    cmds = al.isolate("192.168.56.1", 8000, allow_out=["192.168.56.1:445"], auto_release_seconds=30,
                      runner=run, systemd=True)
    seen = run.cmds()
    assert seen[0] == al.build_cancel_auto_release_command()          # older timers stopped first
    assert seen[1] == ["nft", "-f", "-"] and "dport 445" in run.calls[1][1]
    timer = seen[2]
    assert timer[:4] == ["systemd-run", "--quiet", "--collect", timer[3]]
    assert timer[3].startswith("--unit=ransomguard-unisolate-") and "--on-active=30s" in timer
    assert timer[-4:] == ["delete", "table", "inet", "ransomguard"]
    assert cmds[-1] == timer


def test_timer_failure_undoes_the_isolation():
    run = FakeRunner(fail={"systemd-run"})
    with pytest.raises(RuntimeError, match="isolation undone"):
        al.isolate("192.168.56.1", 8000, auto_release_seconds=30, runner=run, systemd=True)
    assert run.cmds()[-1] == al.build_release_command()


def test_nft_failure_raises():
    with pytest.raises(RuntimeError, match="nft failed"):
        al.isolate("192.168.56.1", 8000, runner=FakeRunner(fail={"-f"}), systemd=False)


def test_no_timer_when_auto_release_is_zero():
    run = FakeRunner()
    cmds = al.isolate("192.168.56.1", 8000, auto_release_seconds=0, runner=run, systemd=True)
    assert cmds == [["nft", "-f", "-"]]
    assert not any(c[0] == "systemd-run" for c in run.cmds())


def test_fallback_timer_without_systemd_is_cancelled_on_release():
    spawned = []

    def spawn(cmd):
        p = subprocess.Popen(["sleep", "60"], start_new_session=True)
        spawned.append((cmd, p))
        return p

    run = FakeRunner()
    al.isolate("192.168.56.1", 8000, auto_release_seconds=5, runner=run, spawn=spawn, systemd=False)
    cmd, proc = spawned[0]
    assert cmd[:2] == ["sh", "-c"] and "sleep 5; nft delete table inet ransomguard" in cmd[2]
    assert proc.poll() is None
    al.release_isolation(runner=run, systemd=False)
    assert proc.wait(timeout=5) is not None                             # the old timer is gone
    assert al.build_cancel_auto_release_command() not in run.cmds()     # no systemctl without systemd


def test_release_cancels_timers_and_is_idempotent():
    run = FakeRunner()
    assert al.release_isolation(runner=run, systemd=True) is True
    assert run.cmds() == [al.build_cancel_auto_release_command(),
                          ["nft", "list", "table", "inet", "ransomguard"], al.build_release_command()]
    not_isolated = FakeRunner(fail={"list"})
    assert al.release_isolation(runner=not_isolated, systemd=True) is False


def _nft_sandbox_available():
    if os.name == "nt" or os.geteuid() != 0 or not (shutil.which("nft") and shutil.which("unshare")):
        return False
    return subprocess.run(["unshare", "-n", "true"], capture_output=True).returncode == 0


@pytest.mark.skipif(not _nft_sandbox_available(), reason="needs root, nft and unshare")
def test_real_nft_in_a_throwaway_network_namespace():
    """Applies, re-applies and releases the real ruleset in a new, empty network namespace
    (never the host's own network)."""
    code = (
        "import subprocess\n"
        "from response import actions_linux as al\n"
        "listed = lambda: subprocess.run(['nft','list','table','inet','ransomguard'], capture_output=True).returncode == 0\n"
        "kw = dict(admin_allow=['192.168.56.1:22'], allow_out=['192.168.56.1:445'], systemd=False)\n"
        "al.isolate('192.168.56.1', 8000, **kw); al.isolate('192.168.56.1', 8000, **kw)\n"
        "assert listed(), 'not applied'\n"
        "assert al.release_isolation(systemd=False) and not listed(), 'not released'\n"
        "assert al.release_isolation(systemd=False) is False\n"
        "print('OK')\n")
    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    r = subprocess.run(["unshare", "-n", sys.executable, "-c", code], cwd=root, capture_output=True,
                       text=True, timeout=60, env={**os.environ, "PYTHONPATH": root})
    assert r.returncode == 0 and "OK" in r.stdout, r.stderr
