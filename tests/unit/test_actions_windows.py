"""response/actions_windows.py: only the netsh command text (written without a Windows machine)."""
from types import SimpleNamespace

import pytest

from response import actions_windows as aw


class FakeRunner:
    def __init__(self, fail_word=None):
        self.calls, self.fail_word = [], fail_word

    def __call__(self, cmd):
        self.calls.append(cmd)
        rc = 1 if self.fail_word and self.fail_word in " ".join(cmd) else 0
        return SimpleNamespace(returncode=rc, stdout="error" if rc else "", stderr="")


def test_isolate_commands_order_and_content(tmp_path):
    cmds = aw.build_isolate_commands("192.168.56.1", 8000, tmp_path / "b.wfw",
                                     admin_allow=["192.168.56.1:3389"], allow_out=["192.168.56.1:445"])
    text = [" ".join(c) for c in cmds]
    assert text[0] == f"netsh advfirewall export {tmp_path / 'b.wfw'}"           # saved first
    assert text[-2] == "netsh advfirewall set allprofiles state on"              # firewall ON
    assert text[-1] == "netsh advfirewall set allprofiles firewallpolicy blockinbound,blockoutbound"
    assert any("dir=out" in t and "remoteip=192.168.56.1" in t and "remoteport=8000" in t for t in text)
    assert any(f"name={aw.RULE_ADMIN}" in t and "dir=in" in t and "localport=3389" in t for t in text)
    assert any(f"name={aw.RULE_ALLOW_OUT}" in t and "dir=out" in t and "remoteport=445" in t for t in text)
    deletes = [t for t in text if "delete rule" in t]
    assert len(deletes) == len(aw.OUR_RULES)


def test_without_admin_entries_inbound_ignores_existing_allow_rules(tmp_path):
    cmds = aw.build_isolate_commands("192.168.56.1", 8000, tmp_path / "b.wfw")
    assert cmds[-1][-1] == "blockinboundalways,blockoutbound"


def test_bad_input_is_refused(tmp_path):
    with pytest.raises(ValueError):
        aw.build_isolate_commands("not-an-ip", 8000, tmp_path / "b.wfw")
    with pytest.raises(ValueError):
        aw.build_isolate_commands("192.168.56.1", 8000, tmp_path / "b.wfw", allow_out=["x:445"])


def test_isolate_keeps_the_first_backup(tmp_path):
    backup = tmp_path / "b.wfw"
    backup.write_text("the policy from before the first isolate")
    run = FakeRunner()
    aw.isolate("192.168.56.1", 8000, runner=run, backup=backup)
    assert not any(c[:3] == ["netsh", "advfirewall", "export"] for c in run.calls)


def test_failed_isolate_restores_and_raises(tmp_path):
    backup = tmp_path / "b.wfw"
    run = FakeRunner(fail_word="firewallpolicy blockinboundalways")
    with pytest.raises(RuntimeError, match="netsh failed"):
        aw.isolate("192.168.56.1", 8000, runner=run, backup=backup)
    assert run.calls[-1][-1] in (str(backup), "blockinbound,allowoutbound")       # best-effort release ran


def test_release_imports_the_backup_and_deletes_it(tmp_path):
    backup = tmp_path / "b.wfw"
    backup.write_text("saved")
    run = FakeRunner()
    assert aw.release_isolation(runner=run, backup=backup) is True
    assert run.calls[-1] == ["netsh", "advfirewall", "import", str(backup)]
    assert not backup.exists()
    run2 = FakeRunner()
    aw.release_isolation(runner=run2, backup=backup)                              # no backup: default policy
    assert run2.calls[-1][-1] == "blockinbound,allowoutbound"


def test_no_auto_release_on_windows():
    assert aw.SUPPORTS_AUTO_RELEASE is False
