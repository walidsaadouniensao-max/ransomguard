"""Owner: C. risk = 0.5*host + 0.2*net + 0.3*ml (weights in config.yaml, fusion).

+0.2 if host_rules >= 0.5 and net_rules >= 0.5 in the same or an adjacent window;
cap at 1; a canary hit sets risk = 1.
Levels: MEDIUM >= 0.4, HIGH >= 0.7, CRITICAL = HIGH plus network evidence or a canary hit.
"""
from common.schemas import Level


def fuse(host: float, net: float, ml: float, canary_hit: bool, cfg: dict) -> tuple[float, Level]:
    raise NotImplementedError
