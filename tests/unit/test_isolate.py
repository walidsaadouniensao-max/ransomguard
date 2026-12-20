"""response/isolate.py: engine address, allow lists, on/off switches and the timer setting."""
import pytest

from response import isolate
from response.safety import ActionRefused


def cfg(url="http://192.168.56.1:8000", **response):
    return {"engine": {"url": url}, "response": response}


def test_engine_endpoint():
    assert isolate.engine_endpoint(cfg()) == ("192.168.56.1", 8000)
    assert isolate.engine_endpoint(cfg("https://10.0.0.5")) == ("10.0.0.5", 443)
    assert isolate.engine_endpoint(cfg("http://[fd00::1]:8000")) == ("fd00::1", 8000)


@pytest.mark.parametrize("url", ["http://127.0.0.1:8000", "http://localhost:8000", "http://[::1]:8000"])
def test_loopback_engine_is_refused(url):
    with pytest.raises(ActionRefused, match="loopback"):
        isolate.engine_endpoint(cfg(url))


def test_unresolvable_engine_is_refused():
    with pytest.raises(ActionRefused, match="cannot resolve"):
        isolate.engine_endpoint(cfg("http://no-such-host.invalid:8000"))


@pytest.mark.parametrize("entry,expected", [
    ("192.168.56.1:22", ("192.168.56.1", 22)), (" 10.0.0.2:445 ", ("10.0.0.2", 445)),
    ("[fd00::2]:445", ("fd00::2", 445)), ("fd00::2:445", ("fd00::2", 445))])
def test_parse_endpoint(entry, expected):
    assert isolate.parse_endpoint(entry) == expected


@pytest.mark.parametrize("entry", ["192.168.56.1", "192.168.56.1:0", "192.168.56.1:70000", "host:22", ":22", ""])
def test_parse_endpoint_refuses_bad_entries(entry):
    with pytest.raises(ValueError):
        isolate.parse_endpoint(entry)


def test_allow_lists():
    c = cfg(isolation_admin_allow=["192.168.56.1:22"], isolation_allow_out=["192.168.56.1:445"])
    assert isolate.allow_lists(c) == (["192.168.56.1:22"], ["192.168.56.1:445"])
    assert isolate.allow_lists(cfg()) == ([], [])
    assert isolate.allow_lists(cfg(isolation_admin_allow=None)) == ([], [])
    with pytest.raises(ValueError):
        isolate.allow_lists(cfg(isolation_allow_out=["192.168.56.1"]))


def test_isolation_switch(monkeypatch):
    monkeypatch.delenv("RG_ENABLE_ISOLATION", raising=False)
    assert isolate.isolation_enabled(cfg()) is False
    assert isolate.isolation_enabled(cfg(isolation_enabled=True)) is True
    monkeypatch.setenv("RG_ENABLE_ISOLATION", "0")
    assert isolate.isolation_enabled(cfg(isolation_enabled=True)) is False
    monkeypatch.setenv("RG_ENABLE_ISOLATION", "1")
    assert isolate.isolation_enabled(cfg()) is True


def test_auto_release_seconds(monkeypatch):
    monkeypatch.delenv("RG_ISOLATION_AUTO_RELEASE", raising=False)
    assert isolate.auto_release_seconds(cfg()) == 30
    assert isolate.auto_release_seconds(cfg(isolation_auto_release_seconds_in_tests=10)) == 10
    monkeypatch.setenv("RG_ISOLATION_AUTO_RELEASE", "0")
    assert isolate.auto_release_seconds(cfg(isolation_auto_release_seconds_in_tests=10)) == 0
