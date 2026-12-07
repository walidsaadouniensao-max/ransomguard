"""Owner: A. Single entry point for the agent: execute(Action) -> ActionResult.

Dispatches by action type, always through safety.check(). B calls this from the
agent's poll loop and from the canary fast path.
"""
from common.schemas import Action, ActionResult


def execute(action: Action) -> ActionResult:
    raise NotImplementedError
