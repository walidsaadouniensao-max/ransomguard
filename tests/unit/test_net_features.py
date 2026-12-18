from pathlib import Path

import pytest

from common.schemas import NetFeatures
from netsensor.net_features import build_window, has_activity, parse_lines

FIX = Path(__file__).resolve().parents[1] / "fixtures" / "zeek"
HOST = "192.168.56.101"
WS = 1765000010.0


@pytest.fixture
def events():
    out = []
    for name in ("smb_files", "dns", "conn"):
        out += parse_lines((FIX / f"{name}.log").read_text().splitlines(), name)
    return out


def test_exact_values_for_the_attack_window(events):
    nf = build_window(events, HOST, WS)
    assert isinstance(nf, NetFeatures)
    assert (nf.window_start, nf.window_end) == (WS, WS + 10)
    assert nf.smb_write_ops == 3 and nf.smb_rename_ops == 1 and nf.smb_delete_ops == 1
    assert nf.smb_distinct_files == 3            # a.docx.locked, b.xlsx.locked, b.xlsx
    assert nf.smb_bytes == 4096 + 8192 + 8192
    assert nf.dns_queries == 5
    assert nf.dns_nxdomain_ratio == 0.5          # 2 NXDOMAIN of 4 rows with a response code
    assert nf.new_dst_ips == 2


def test_window_boundaries_and_other_hosts_are_excluded(events):
    nf = build_window(events, HOST, WS)
    assert nf.smb_write_ops == 3                 # ts 09.99 (before) and 20.00 (after) are out
    other = build_window(events, "192.168.56.77", WS)
    assert other.smb_write_ops == 1 and other.dns_queries == 0
    assert build_window(events, HOST, WS + 10).smb_write_ops == 1   # the 20.00 event


def test_new_destination_ips_use_the_seen_set(events):
    seen = {"192.168.56.1"}
    assert build_window(events, HOST, WS, seen).new_dst_ips == 1
    assert seen == {"192.168.56.1", "203.0.113.9"}
    assert build_window(events, HOST, WS, seen).new_dst_ips == 0


def test_empty_window_has_no_activity(events):
    nf = build_window(events, HOST, WS + 100)
    assert not has_activity(nf) and nf.dns_nxdomain_ratio == 0.0
    assert has_activity(build_window(events, HOST, WS))


def test_parse_skips_garbage():
    lines = ["", "#fields ts uid", "not json", '{"no_ts": 1}', '{"ts": "NaN"}',
             "[]", '{"ts": "12.5", "action": "x"}']
    out = parse_lines(lines, "smb_files")
    assert len(out) == 1 and out[0]["ts"] == 12.5 and out[0]["_log"] == "smb_files"


def test_optional_or_malformed_smb_fields_do_not_count_empty_names_or_crash():
    nf = build_window([
        {"ts": 1, "id.orig_h": HOST, "_log": "smb_files", "action": "SMB::FILE_WRITE",
         "name": None, "size": "invalid"},
        {"ts": 2, "id.orig_h": HOST, "_log": "smb_files", "action": "SMB::FILE_WRITE",
         "size": -5},
    ], HOST, 0)
    assert nf.smb_write_ops == 2
    assert nf.smb_bytes == 0
    assert nf.smb_distinct_files == 0


def test_result_validates_against_the_contract(events):
    nf = build_window(events, HOST, WS)
    assert NetFeatures.model_validate(nf.model_dump(mode="json")) == nf
