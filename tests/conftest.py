"""Shared fixtures. `cfg` is a PINNED copy of the plan's defaults, so unit tests do not
break when the team tunes thresholds in config.yaml."""
import copy

import pytest

BASE_CFG = {
    "engine": {"url": "http://127.0.0.1:8000", "token": "test-token", "db_path": ":memory:",
               "redeliver_seconds": 15, "active_alert_windows": 6},
    "policy": {"calm_windows": 2},
    "hosts": {"victim": {"ips": ["192.168.56.101"], "os": "linux"}},
    "rules": {
        "host": {
            "canary_hits": {"min": 1, "score": 0.95},
            "ransom_note_seen": {"min": 1, "score": 0.60},
            "ext_changes": {"min": 20, "score": 0.60},
            "high_entropy_writes": {"min": 15, "score": 0.50},
            "files_modified": {"min": 100, "score": 0.30},
        },
        "net": {
            "smb_rename_ops": {"min": 20, "score": 0.60},
            "smb_write_ops": {"min": 50, "score": 0.40},
            "smb_distinct_files": {"min": 40, "score": 0.40},
            "dns_nxdomain_ratio": {"min": 0.5, "score": 0.20},
        },
    },
    "fusion": {"w_host": 0.5, "w_net": 0.2, "w_ml": 0.3, "both_bonus": 0.2,
               "medium": 0.4, "high": 0.7},
}


@pytest.fixture
def cfg():
    return copy.deepcopy(BASE_CFG)
