"""Contract tests: every example validates against its schema, and the shared
constants stay consistent. Producers: validate your output with the same models."""
import json
from pathlib import Path

import pytest

from common import schemas as s

EX = Path(__file__).resolve().parents[2] / "contracts" / "examples"

CASES = {
    "proc_ref": s.ProcRef,
    "host_features": s.HostFeatures,
    "net_features": s.NetFeatures,
    "alert": s.Alert,
    "action": s.Action,
    "action_result": s.ActionResult,
    "timeline_event": s.TimelineEvent,
    "verdict": s.Verdict,
    "model_meta": s.ModelMeta,
}


@pytest.mark.parametrize("name,model", CASES.items())
def test_example_validates(name, model):
    data = json.loads((EX / f"{name}.json").read_text())
    obj = model.model_validate(data)
    assert model.model_validate(obj.model_dump(mode="json")) == obj


def test_every_example_file_is_covered():
    files = {p.stem for p in EX.glob("*.json")}
    assert files == set(CASES), f"examples without a test: {files ^ set(CASES)}"


def test_feature_order_matches_host_features():
    for name in s.FEATURE_ORDER:
        assert name in s.HostFeatures.model_fields, name


def test_model_meta_uses_frozen_feature_order():
    meta = json.loads((EX / "model_meta.json").read_text())
    assert meta["feature_order"] == s.FEATURE_ORDER


def test_committed_model_meta_is_valid():
    meta = json.loads((EX.parents[1] / "ml" / "model" / "meta.json").read_text())
    s.ModelMeta.model_validate(meta)
    assert meta["feature_order"] == s.FEATURE_ORDER
