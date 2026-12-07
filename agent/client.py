"""Owner: B. HTTP client for the engine API (contract C10).

Posts HostFeatures and TimelineEvents with the X-RG-Token header, keeps a retry
queue on disk if the engine is down, and polls GET /v1/actions.
"""
from common.schemas import Action, ActionResult, HostFeatures, TimelineEvent


def post_host_features(hf: HostFeatures) -> None:
    raise NotImplementedError


def post_timeline(events: list[TimelineEvent]) -> None:
    raise NotImplementedError


def get_actions(host_id: str) -> list[Action]:
    raise NotImplementedError


def post_action_result(result: ActionResult) -> None:
    raise NotImplementedError
