"""Owner: C decides, A executes.

The response is a LADDER per level. Steps are queued one at a time: the next step
is queued only when the previous one has a result.

  MEDIUM   : suspend            (auto-resume after 2 calm windows)
  HIGH     : suspend -> kill -> quarantine
  CRITICAL : suspend -> kill -> quarantine -> isolate

A process step that fails (stale target, refused by safety) blocks the remaining
process steps; the host-level step (isolate) is still queued. Allowlisted targets
get no process actions. Alerts without a target (network-only) only get isolate.
"""
from dataclasses import dataclass
from typing import Optional
from uuid import uuid4

from common.schemas import Action, ActionType, Alert, Level, ProcRef
from common.timeutil import now_utc

LADDER: dict[Level, list[ActionType]] = {
    Level.LOW: [],
    Level.MEDIUM: [ActionType.suspend],
    Level.HIGH: [ActionType.suspend, ActionType.kill, ActionType.quarantine],
    Level.CRITICAL: [ActionType.suspend, ActionType.kill, ActionType.quarantine, ActionType.isolate],
}
HOST_LEVEL = {ActionType.isolate, ActionType.release_isolation}


@dataclass
class ActionState:
    action: Action
    status: str            # pending | delivered | done | failed


def new_action(type_: ActionType, alert: Alert, now: Optional[float] = None) -> Action:
    return Action(
        action_id=f"x-{uuid4().hex[:8]}",
        alert_id=alert.alert_id,
        host_id=alert.host_id,
        type=type_,
        target=None if type_ in HOST_LEVEL else alert.target,
        created_at=now if now is not None else now_utc(),
    )


def target_key(target: Optional[ProcRef]) -> Optional[str]:
    """Allowlist key. Plan: the binary's hash. HostFeatures carries no hash, so use
    exe + command line until the agent exposes one."""
    if target is None:
        return None
    return f"{target.exe or target.name}::{' '.join(target.cmdline)}"


def decide(alert: Alert, states: list[ActionState], allowlisted: bool = False,
           now: Optional[float] = None) -> list[Action]:
    """Return the next action(s) to queue for this alert (empty = nothing to do or waiting)."""
    latest: dict[ActionType, ActionState] = {}
    for s in states:
        latest[s.action.type] = s

    process_blocked = False
    for step in LADDER[alert.level]:
        host_level = step in HOST_LEVEL
        if not host_level and (alert.target is None or allowlisted or process_blocked):
            continue
        st = latest.get(step)
        if st is None:
            return [new_action(step, alert, now)]
        if st.status in ("pending", "delivered"):
            return []                     # wait for the result before going further
        if st.status == "failed" and not host_level:
            process_blocked = True
    return []


def maybe_resume(alert: Alert, states: list[ActionState], calm_windows: int,
                 calm_needed: int = 2, now: Optional[float] = None) -> Optional[Action]:
    """MEDIUM only: after calm windows, resume a suspended process that was never killed."""
    if alert.level != Level.MEDIUM or alert.target is None or calm_windows < calm_needed:
        return None
    types = {s.action.type: s for s in states}
    suspended = ActionType.suspend in types and types[ActionType.suspend].status == "done"
    if suspended and ActionType.kill not in types and ActionType.resume not in types:
        return new_action(ActionType.resume, alert, now)
    return None


def release_actions(alert: Alert, states: list[ActionState], now: Optional[float] = None) -> list[Action]:
    """Undo what was done (false positive, or release by the analyst)."""
    done = {s.action.type for s in states if s.status == "done"}
    queued = {s.action.type for s in states}
    out: list[Action] = []
    if (ActionType.suspend in done and ActionType.kill not in done
            and ActionType.resume not in queued and alert.target is not None):
        out.append(new_action(ActionType.resume, alert, now))
    if ActionType.quarantine in done and ActionType.release_quarantine not in queued:
        out.append(new_action(ActionType.release_quarantine, alert, now))
    if ActionType.isolate in done and ActionType.release_isolation not in queued:
        out.append(new_action(ActionType.release_isolation, alert, now))
    return out
