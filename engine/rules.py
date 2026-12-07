"""Owner: C. Host and network rules (thresholds in config.yaml, section rules).

Rule scores combine as 1 - prod(1 - s).
"""
from math import prod

from common.schemas import HostFeatures, NetFeatures


def combine(scores: list[float]) -> float:
    return 1.0 - prod(1.0 - s for s in scores)


def host_rules(hf: HostFeatures, cfg: dict) -> tuple[float, list[str]]:
    """Return (score, reasons)."""
    raise NotImplementedError


def net_rules(nf: NetFeatures, cfg: dict) -> tuple[float, list[str]]:
    raise NotImplementedError
