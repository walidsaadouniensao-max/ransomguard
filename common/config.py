"""Loads config.yaml. Override the path with the RG_CONFIG env variable, the agent's
API token with RG_TOKEN and the analyst's token with RG_ANALYST_TOKEN (so real tokens
never have to be committed)."""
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
    if os.environ.get("RG_ANALYST_TOKEN"):
        cfg["engine"]["analyst_token"] = os.environ["RG_ANALYST_TOKEN"]
    return cfg


def analyst_token(cfg: dict) -> str:
    """Token for the analyst routes (verdicts, release, allowlist, dashboard reads).
    Without engine.analyst_token / RG_ANALYST_TOKEN it is the same as the agent's token."""
    eng = cfg.get("engine", {})
    return eng.get("analyst_token") or eng["token"]
