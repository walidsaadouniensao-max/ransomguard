"""C7 -> C8: the executor answers every Action with a valid ActionResult for the same action_id,
never raises, and never reports success in dry-run. Uses the example action from
contracts/examples/ (its process does not exist here) and a backend that does nothing."""
import json
import math
from pathlib import Path

import pytest

from common.schemas import Action, ActionResult, ActionType
from response.executor import Executor

EX = Path(__file__).resolve().parents[2] / "contracts" / "examples"


class NoopBackend:
    SUPPORTS_AUTO_RELEASE = True

    def suspend(self, p):
        pass

    def resume(self, p):
        pass

    def kill(self, p):
        pass

    def isolate(self, ip, port, **kw):
        return []

    def release_isolation(self, **kw):
        return True


def example_action(typ: ActionType) -> Action:
    data = json.loads((EX / "action.json").read_text())
    return Action.model_validate({**data, "type": typ.value})


@pytest.fixture
def executor_cfg(tmp_path):
    return {"engine": {"url": "http://192.168.56.1:8000"}, "agent": {"watch_dirs": []},
            "response": {"quarantine_dir": str(tmp_path / "quarantine")}}


@pytest.mark.parametrize("dry_run", [True, False])
@pytest.mark.parametrize("typ", list(ActionType))
def test_every_action_gets_a_valid_result(typ, dry_run, executor_cfg):
    action = example_action(typ)
    res = Executor(executor_cfg, dry_run=dry_run, backend=NoopBackend()).execute(action)
    assert isinstance(res, ActionResult) and res.action_id == action.action_id
    assert ActionResult.model_validate(json.loads(res.model_dump_json())) == res   # what the agent posts
    assert math.isfinite(res.finished_at) and len(res.detail) <= 500 and res.detail
    if dry_run:
        assert res.ok is False and res.detail.startswith("DRY-RUN")


@pytest.mark.parametrize("typ", [ActionType.suspend, ActionType.kill, ActionType.resume])
def test_a_process_that_is_gone_is_refused(typ, executor_cfg):
    res = Executor(executor_cfg, dry_run=False, backend=NoopBackend()).execute(example_action(typ))
    assert res.ok is False
