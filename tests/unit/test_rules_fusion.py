from common.schemas import HostFeatures, Level, NetFeatures
from engine.fusion import fuse, max_level
from engine.rules import host_rules, net_rules


def hf(**kw):
    return HostFeatures(host_id="victim", window_start=0, window_end=10, **kw)


def nf(**kw):
    return NetFeatures(host_ip="192.168.56.101", window_start=0, window_end=10, **kw)


def test_no_rule_fires_on_quiet_window(cfg):
    assert host_rules(hf(), cfg) == (0.0, [])
    assert net_rules(nf(), cfg) == (0.0, [])


def test_single_host_rule(cfg):
    score, reasons = host_rules(hf(ransom_note_seen=True), cfg)
    assert score == 0.6 and reasons == ["ransom_note_seen>=1 (got 1)"]


def test_host_rules_combine(cfg):
    score, reasons = host_rules(hf(ext_changes=30, high_entropy_writes=20), cfg)
    assert abs(score - 0.8) < 1e-9 and len(reasons) == 2     # 1 - 0.4*0.5


def test_threshold_is_inclusive(cfg):
    assert abs(host_rules(hf(ext_changes=20), cfg)[0] - 0.6) < 1e-9
    assert host_rules(hf(ext_changes=19), cfg)[0] == 0.0


def test_net_rules(cfg):
    score, reasons = net_rules(nf(smb_rename_ops=25, smb_write_ops=60), cfg)
    assert abs(score - (1 - 0.4 * 0.6)) < 1e-9
    assert any("smb_rename_ops" in r for r in reasons)
    assert abs(net_rules(nf(dns_nxdomain_ratio=0.5), cfg)[0] - 0.2) < 1e-9


def test_canary_forces_critical(cfg):
    assert fuse(0.95, 0.0, 0.0, True, cfg) == (1.0, Level.CRITICAL)


def test_low_and_medium(cfg):
    risk, level = fuse(0.0, 0.0, 0.0, False, cfg)
    assert (risk, level) == (0.0, Level.LOW)
    risk, level = fuse(0.6, 0.0, 0.5, False, cfg)           # 0.30 + 0.15 = 0.45
    assert abs(risk - 0.45) < 1e-9 and level == Level.MEDIUM


def test_high_without_network_evidence(cfg):
    risk, level = fuse(0.9, 0.0, 0.9, False, cfg)           # 0.45 + 0.27 = 0.72
    assert level == Level.HIGH


def test_both_bonus_and_critical(cfg):
    risk, level = fuse(0.6, 0.6, 0.0, False, cfg)           # 0.30 + 0.12 + 0.2 = 0.62
    assert abs(risk - 0.62) < 1e-9 and level == Level.MEDIUM
    risk, level = fuse(0.9, 0.6, 0.5, False, cfg)           # 0.45 + 0.12 + 0.15 + 0.2
    assert abs(risk - 0.92) < 1e-9 and level == Level.CRITICAL
    risk, _ = fuse(1.0, 1.0, 1.0, False, cfg)               # capped at 1
    assert risk == 1.0


def test_adjacent_window_gives_bonus_and_critical(cfg):
    _, level = fuse(0.9, 0.0, 0.9, False, cfg, net_adjacent=0.8)
    assert level == Level.CRITICAL


def test_max_level():
    assert max_level(Level.MEDIUM, Level.HIGH) == Level.HIGH
    assert max_level(Level.CRITICAL, Level.LOW) == Level.CRITICAL
