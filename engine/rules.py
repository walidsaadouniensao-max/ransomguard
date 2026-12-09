"""Owner: C. Host and network rules (thresholds in config.yaml, section `rules`).

Each rule is `field >= min` and carries a score. The scores of the rules that fire
combine as 1 - prod(1 - s), so several weak signs add up but never exceed 1.
"""
from math import prod

from common.schemas import HostFeatures, NetFeatures


def combine(scores: list[float]) -> float:
    return 1.0 - prod(1.0 - s for s in scores)


def _apply(obj, rules: dict) -> tuple[float, list[str]]:
    scores: list[float] = []
    reasons: list[str] = []
    for field, spec in rules.items():
        value = getattr(obj, field, None)
        if value is None:
            continue
        value = float(value)  # bool -> 0.0 / 1.0
        if value >= spec["min"]:
            scores.append(float(spec["score"]))
            reasons.append(f"{field}>={spec['min']} (got {value:g})")
    return combine(scores), reasons


def host_rules(hf: HostFeatures, cfg: dict) -> tuple[float, list[str]]:
    """Return (score, reasons) for one host window."""
    return _apply(hf, cfg["rules"]["host"])


def net_rules(nf: NetFeatures, cfg: dict) -> tuple[float, list[str]]:
    """Return (score, reasons) for one network window."""
    return _apply(nf, cfg["rules"]["net"])
