"""Loads config.yaml. Override the path with the RG_CONFIG env variable and the
API token with RG_TOKEN (so the real token never has to be committed)."""
import os
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent


def load_config(path: str | None = None) -> dict:
    cfg_path = Path(path or os.environ.get("RG_CONFIG") or ROOT / "config.yaml")
    with open(cfg_path) as f:
        cfg = yaml.safe_load(f)
    if os.environ.get("RG_TOKEN"):
        cfg["engine"]["token"] = os.environ["RG_TOKEN"]
    return cfg
