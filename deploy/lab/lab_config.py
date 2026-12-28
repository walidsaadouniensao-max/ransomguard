"""Container entry point: config.yaml with the lab's fixed addresses, then the real command.

Rules, weights and thresholds still come from the repo's config.yaml. Only what depends on
the containers is replaced, so nobody edits an address when the network changes.
"""
import os
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
OUT = "/tmp/ransomguard.yaml"


def lab_config(cfg: dict) -> dict:
    cfg["engine"]["url"] = "http://engine:8000"
    cfg["engine"]["db_path"] = "/data/ransomguard.db"
    net = cfg.setdefault("netsensor", {})
    net["zeek_log_dir"] = "/zeek-logs"
    # Only the victim VM uses this share, and Docker may hide the VM's address from Zeek.
    net["smb_clients_are"] = cfg["agent"]["host_id"]
    return cfg


def main() -> None:
    if len(sys.argv) < 2:
        sys.exit("usage: lab_config.py COMMAND [ARG...]")
    cfg = yaml.safe_load((ROOT / "config.yaml").read_text(encoding="utf-8"))
    Path(OUT).write_text(yaml.safe_dump(lab_config(cfg), sort_keys=False), encoding="utf-8")
    os.environ["RG_CONFIG"] = OUT
    if not os.environ.get("RG_ANALYST_TOKEN"):
        os.environ.pop("RG_ANALYST_TOKEN", None)
    os.execvp(sys.argv[1], sys.argv[1:])


if __name__ == "__main__":
    main()
