"""Producer contract tests (B): what the agent sends must validate against
common/schemas.py, exactly like the engine will parse it."""
import json
import os
from pathlib import Path

from agent.collector_fs import FileEvent
from agent.collector_proc import ProcSampler
from agent.features import build_window
from common.schemas import HostFeatures, ProcRef

EX = Path(__file__).resolve().parents[2] / "contracts" / "examples"


def test_host_features_output_validates(tmp_path):
    f = tmp_path / "x.docx.locked"
    f.write_bytes(os.urandom(4096))
    events = [FileEvent(1765000011.0, "moved", str(tmp_path / "x.docx"), str(f))]
    procs = [ProcRef.model_validate(json.loads((EX / "proc_ref.json").read_text()))]
    hf = build_window(events, procs, 1765000010.0, "victim-ubuntu")
    wire = json.loads(hf.model_dump_json())
    assert HostFeatures.model_validate(wire) == hf
    assert set(wire) == set(json.loads((EX / "host_features.json").read_text()))
    assert wire["window_end"] - wire["window_start"] == 10


def test_proc_sampler_output_validates():
    s = ProcSampler(exclude_pids=set())
    s.sample()
    for r in s.sample():
        ProcRef.model_validate(json.loads(r.model_dump_json()))
