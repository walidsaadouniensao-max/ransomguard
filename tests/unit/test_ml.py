"""ml/: the feature vector, synthetic data, training, the live Scorer and the baseline recorder.
Training runs on a small SYNTHETIC set: it proves the pipeline, not detection quality."""
import json
import logging
import math
from pathlib import Path

import numpy as np
import pytest
import sklearn

from common.schemas import FEATURE_ORDER, HostFeatures
from ml import record_baseline, synthetic, train_iforest, transform
from ml.scorer import ModelError, Scorer

WS = 1_700_000_000.0


def hf(**kw):
    return HostFeatures(host_id="victim-ubuntu", window_start=WS, window_end=WS + 10, **kw)


def write_rows(path: Path, rows, watch=("/home/victim/testlab",)) -> str:
    path.write_text("".join(r.model_dump_json() + "\n" for r in rows))
    Path(str(path) + ".meta.json").write_text(json.dumps({"watch_dirs": list(watch)}))
    return str(path)


# ---------- transform ----------

def test_feature_row_order_and_cleaning():
    row = transform.feature_row(hf(files_modified=3, bytes_written=100, mean_write_entropy=7.5))
    assert len(row) == len(FEATURE_ORDER)
    assert row[FEATURE_ORDER.index("files_modified")] == 3.0
    assert row[FEATURE_ORDER.index("mean_write_entropy")] == 7.5
    d = {k: 0 for k in FEATURE_ORDER} | {"files_created": -4, "bytes_written": math.inf, "distinct_dirs": 2}
    row = transform.feature_row(d)
    assert row[FEATURE_ORDER.index("files_created")] == 0.0          # negative -> 0
    assert row[FEATURE_ORDER.index("bytes_written")] == 0.0          # not finite -> 0
    assert transform.feature_row(d, ["distinct_dirs"]) == [2.0]


def test_to_matrix_is_log1p():
    m = transform.to_matrix([hf(files_modified=9), hf()])
    assert m.shape == (2, len(FEATURE_ORDER))
    assert m[0, FEATURE_ORDER.index("files_modified")] == pytest.approx(math.log(10))
    assert not m[1].any()
    assert transform.to_matrix([]).shape == (0, len(FEATURE_ORDER))


def test_load_jsonl_drops_attack_windows_and_bad_lines(tmp_path):
    p = tmp_path / "b.jsonl"
    p.write_text(hf(files_modified=1).model_dump_json() + "\n" + hf(canary_hits=1).model_dump_json() + "\n"
                 + hf(ransom_note_seen=True).model_dump_json() + "\nnot json\n\n")
    rows, rep = transform.load_jsonl(p)
    assert len(rows) == 1 and rep == {"file": str(p), "lines": 4, "bad": 1, "flagged_dropped": 2, "kept": 1}
    rows, _ = transform.load_jsonl(p, drop_attack_flags=False)
    assert len(rows) == 3


def test_synthetic_data_is_marked(tmp_path):
    rows = synthetic.make("benign", 5) + synthetic.make("attack", 5)
    assert all(transform.is_synthetic(r) for r in rows)
    assert not transform.is_synthetic(hf())
    assert all(r.window_start % 10 == 0 for r in rows)
    out = tmp_path / "s.jsonl"
    synthetic.write_jsonl(rows, str(out))
    assert json.loads(Path(str(out) + ".meta.json").read_text())["synthetic"] is True


# ---------- training ----------

def test_split_is_time_ordered_per_file():
    a = [hf().model_copy(update={"window_start": WS + 10 * i}) for i in range(10)]
    train, hold = train_iforest.split_time_ordered([list(reversed(a))], 0.2)
    assert [r.window_start for r in hold] == [WS + 80, WS + 90]
    assert len(train) == 8 and max(r.window_start for r in train) == WS + 70


def test_calibrate_never_returns_equal_thresholds():
    lo, hi = train_iforest.calibrate(np.full(50, 0.4))
    assert hi > lo


def test_train_refuses_synthetic_without_the_flag(tmp_path):
    f = tmp_path / "syn.jsonl"
    synthetic.write_jsonl(synthetic.make("benign", 100), str(f))
    with pytest.raises(SystemExit, match="REFUSED: synthetic"):
        train_iforest.train([str(f)], str(tmp_path / "model"))
    assert not (tmp_path / "model").exists()


def test_train_refuses_mixed_and_small_real_sets(tmp_path):
    syn = tmp_path / "syn.jsonl"
    synthetic.write_jsonl(synthetic.make("benign", 100), str(syn))
    real = write_rows(tmp_path / "real.jsonl",
                      [hf(files_modified=i % 3).model_copy(update={"window_start": WS + 10 * i}) for i in range(100)])
    with pytest.raises(SystemExit, match="mixed"):
        train_iforest.train([str(syn), real], str(tmp_path / "m1"), allow_synthetic=True)
    with pytest.raises(SystemExit, match="REFUSED: 100 windows"):
        train_iforest.train([real], str(tmp_path / "m2"))


@pytest.fixture(scope="module")
def synthetic_model(tmp_path_factory):
    d = tmp_path_factory.mktemp("ml")
    f = d / "syn.jsonl"
    synthetic.write_jsonl(synthetic.make("benign", 600, seed=3), str(f))
    meta = train_iforest.train([str(f)], str(d / "model"), allow_synthetic=True)
    return d / "model", meta


def test_train_on_synthetic_writes_a_labelled_model(synthetic_model):
    model_dir, meta = synthetic_model
    assert (model_dir / "iforest.joblib").exists()
    saved = json.loads((model_dir / "meta.json").read_text())
    assert saved == meta
    assert saved["synthetic"] is True and saved["trained_on"].startswith("SYNTHETIC")
    assert saved["feature_order"] == FEATURE_ORDER and saved["thr_high"] > saved["thr_low"]
    assert saved["sklearn_version"] == sklearn.__version__
    assert saved["n_train"] == 480 and saved["n_holdout"] == 120
    assert saved["watch_dirs"] == [["(synthetic)"]]


# ---------- Scorer ----------

def test_scorer_ranks_an_attack_above_normal_activity(synthetic_model):
    model_dir, _ = synthetic_model
    s = Scorer(str(model_dir))
    assert s.synthetic and not s.stub
    attack = [s.score(w) for w in synthetic.make("attack", 20, seed=9)]
    idle = s.score(hf())
    assert all(0.0 <= x <= 1.0 for x in attack + [idle])
    assert min(attack) > idle
    assert min(attack) >= 0.9      # far outside the benign hold-out


def test_scorer_stub_mode(tmp_path):
    (tmp_path / "meta.json").write_text(json.dumps({
        "feature_order": FEATURE_ORDER, "thr_low": 0.0, "thr_high": 1.0, "trained_on": "stub (day 1)",
        "sklearn_version": "0.0.0"}))
    s = Scorer(str(tmp_path))
    assert s.stub and s.score(hf(files_modified=500, ext_changes=500)) == 0.0


def test_repo_model_dir_still_loads():
    # ml/model in the repo is the day-1 stub until the real model is trained
    s = Scorer("ml/model")
    assert s.stub or s.model is not None


def _copy_model(src: Path, dst: Path, **meta_changes) -> str:
    dst.mkdir()
    (dst / "iforest.joblib").write_bytes((src / "iforest.joblib").read_bytes())
    meta = json.loads((src / "meta.json").read_text()) | meta_changes
    (dst / "meta.json").write_text(json.dumps(meta))
    return str(dst)


def test_scorer_errors_are_logged_before_raising(tmp_path, synthetic_model, caplog, monkeypatch):
    model_dir, _ = synthetic_model
    monkeypatch.delenv("RG_ALLOW_SKLEARN_MISMATCH", raising=False)
    caplog.set_level(logging.ERROR, logger="ransomguard.scorer")
    cases = {
        "missing meta": (str(tmp_path / "nothing-here"), "meta.json"),
        "feature order": (_copy_model(model_dir, tmp_path / "order", feature_order=FEATURE_ORDER[::-1]),
                          "feature_order"),
        "thresholds": (_copy_model(model_dir, tmp_path / "thr", thr_low=1.0, thr_high=1.0), "thr_high"),
        "sklearn": (_copy_model(model_dir, tmp_path / "skl", sklearn_version="0.1.0"), "scikit-learn 0.1.0"),
    }
    for name, (path, words) in cases.items():
        caplog.clear()
        with pytest.raises(ModelError, match=words):
            Scorer(path)
        assert any("not loaded" in r.getMessage() and words in r.getMessage() for r in caplog.records), name


def test_sklearn_mismatch_can_be_allowed(tmp_path, synthetic_model, monkeypatch):
    model_dir, _ = synthetic_model
    path = _copy_model(model_dir, tmp_path / "skl", sklearn_version="0.1.0")
    monkeypatch.setenv("RG_ALLOW_SKLEARN_MISMATCH", "1")
    assert Scorer(path).model is not None


# ---------- baseline recorder ----------

def test_record_uses_the_config_watch_dirs(tmp_path):
    cfg = {"agent": {"host_id": "victim-ubuntu", "watch_dirs": ["/home/victim/testlab", "/home/victim/benignlab"],
                     "canary_names": ["c.docx"], "skip_entropy_ext": [".zip"], "entropy_threshold": 7.5}}
    calls = []

    def recorder(out, seconds, watch, host_id, canaries, skip, thr):
        calls.append((seconds, watch, host_id))
        Path(out).write_text("")
        return 0

    out = record_baseline.record("office", 0.5, out_dir=str(tmp_path), cfg=cfg, recorder=recorder)
    assert calls == [(1800.0, cfg["agent"]["watch_dirs"], "victim-ubuntu")]
    assert out.name.startswith("office-") and out.suffix == ".jsonl"
    side = json.loads(Path(str(out) + ".meta.json").read_text())
    assert side["watch_dirs"] == cfg["agent"]["watch_dirs"] and side["synthetic"] is False


def test_check_reports_problems(tmp_path):
    rows = [hf().model_copy(update={"window_start": WS + 10 * i}) for i in range(30)]
    a = write_rows(tmp_path / "a.jsonl", rows, watch=["/home/victim/testlab"])
    b = write_rows(tmp_path / "b.jsonl", rows, watch=["/elsewhere"])
    syn = tmp_path / "syn.jsonl"
    synthetic.write_jsonl(synthetic.make("benign", 10), str(syn))
    rep = record_baseline.check([a, b, str(syn)])
    text = " | ".join(rep["issues"])
    assert rep["files"] == 3 and rep["windows"] == 70
    assert "SYNTHETIC" in text and "only 0.2 h" in text and "DIFFERENT watched folders" in text
    only_idle = record_baseline.check([a])
    assert only_idle["idle_fraction"] == 1.0 and any("idle" in i for i in only_idle["issues"])
