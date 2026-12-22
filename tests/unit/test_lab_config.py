"""deploy/lab/lab_config.py changes the addresses only, never the detection settings."""
import copy
import importlib.util
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("lab_config", ROOT / "deploy" / "lab" / "lab_config.py")
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)


def test_lab_config_keeps_the_detection_settings():
    base = yaml.safe_load((ROOT / "config.yaml").read_text(encoding="utf-8"))
    out = lab.lab_config(copy.deepcopy(base))
    for section in ("windows", "hosts", "agent", "rules", "fusion", "ml", "response"):
        assert out[section] == base[section]
    assert out["engine"]["url"] == "http://engine:8000"
    assert out["netsensor"]["smb_clients_are"] in out["hosts"]
