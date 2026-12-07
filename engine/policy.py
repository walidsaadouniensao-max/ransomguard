"""Owner: C decides, A executes.

MEDIUM: suspend, re-evaluate 2 windows, resume if risk drops.
HIGH: suspend -> evidence -> kill -> quarantine.
CRITICAL: HIGH + isolate. Canary hit: the agent already suspended locally.
"""
from common.schemas import Action, Alert


def decide(alert: Alert, cfg: dict) -> list[Action]:
    raise NotImplementedError
