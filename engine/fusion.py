"""Owner: C. Fusion of rules and ML into one risk and a level.

risk = w_host*host + w_net*net + w_ml*ml            (weights in config.yaml, `fusion`)
+ bonus if host >= 0.5 and the network score is >= 0.5 in the same or an adjacent window
capped at 1. A canary hit sets risk = 1.
Levels: MEDIUM >= 0.4, HIGH >= 0.7, CRITICAL = HIGH plus network evidence, or a canary hit.
"""
from typing import Optional

from common.schemas import Level

ORDER = {Level.LOW: 0, Level.MEDIUM: 1, Level.HIGH: 2, Level.CRITICAL: 3}


def max_level(a: Level, b: Level) -> Level:
    return a if ORDER[a] >= ORDER[b] else b


def fuse(host: float, net: float, ml: float, canary_hit: bool, cfg: dict,
         net_adjacent: Optional[float] = None) -> tuple[float, Level]:
    """net = network rule score of the same window; net_adjacent = best score over the
    same and the two adjacent windows (defaults to net)."""
    f = cfg["fusion"]
    adj = net if net_adjacent is None else max(net, net_adjacent)

    if canary_hit:
        return 1.0, Level.CRITICAL

    risk = f["w_host"] * host + f["w_net"] * net + f["w_ml"] * ml
    if host >= 0.5 and adj >= 0.5:
        risk += f["both_bonus"]
    risk = min(1.0, risk)

    if risk >= f["high"]:
        level = Level.CRITICAL if adj >= 0.5 else Level.HIGH
    elif risk >= f["medium"]:
        level = Level.MEDIUM
    else:
        level = Level.LOW
    return risk, level
