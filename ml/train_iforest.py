"""Owner: A. Train the Isolation Forest on NORMAL activity only. (The notebook calls this file.)

    python -m ml.train_iforest --data data/baseline/*.jsonl --out ml/model
    python -m ml.train_iforest --data data/synthetic/*.jsonl --out ml/model_synthetic --allow-synthetic

Pipeline: ml.transform (log1p, FEATURE_ORDER) -> StandardScaler -> IsolationForest(n_estimators=200,
contamination="auto", random_state=42). Hold-out = the LAST 20 % of every file in time order
(a random split leaks: neighbouring windows are almost identical). thr_low = 95th and thr_high =
99.9th percentile of the anomaly score on the hold-out. meta.json pins the scikit-learn version.
Synthetic data is refused unless --allow-synthetic, and then trained_on says SYNTHETIC.
"""
from __future__ import annotations

import argparse
import glob
import hashlib
import json
import platform
import sys
import time
from pathlib import Path
from typing import Optional

import joblib
import numpy as np
import sklearn
from sklearn.ensemble import IsolationForest
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from common.schemas import FEATURE_ORDER, ModelMeta
from ml import transform

MIN_WINDOWS_REAL = 2000        # about 5.5 hours of 10 s windows
MIN_WINDOWS_ABSOLUTE = 40      # even with --allow-small
MIN_HOLDOUT_ABSOLUTE = 10
MIN_HOLDOUT_FOR_P999 = 1000    # below this the 99.9th percentile is just the maximum


def split_time_ordered(per_file: list[list], holdout_frac: float = 0.2) -> tuple[list, list]:
    train, hold = [], []
    for rows in per_file:
        rows = sorted(rows, key=lambda r: r.window_start)
        cut = int(round(len(rows) * (1 - holdout_frac)))
        train += rows[:cut]
        hold += rows[cut:]
    return train, hold


def fit(train_rows: list, seed: int = 42) -> Pipeline:
    X = transform.to_matrix(train_rows)
    pipe = Pipeline([("scale", StandardScaler()),
                     ("iforest", IsolationForest(n_estimators=200, contamination="auto", random_state=seed))])
    pipe.fit(X)
    return pipe


def anomaly(pipe: Pipeline, rows: list) -> np.ndarray:
    return -pipe.score_samples(transform.to_matrix(rows))


def calibrate(hold_scores: np.ndarray) -> tuple[float, float]:
    lo, hi = float(np.percentile(hold_scores, 95)), float(np.percentile(hold_scores, 99.9))
    if not hi > lo:  # degenerate hold-out (e.g. almost only idle windows)
        hi = lo + max(1e-6, abs(lo) * 0.05)
    return lo, hi


def train(files: list[str], out_dir: str, *, allow_synthetic: bool = False, allow_small: bool = False,
          seed: int = 42, holdout_frac: float = 0.2, watch_dirs: Optional[list[str]] = None) -> dict:
    per_file, reports, hashes = [], [], {}
    for fp in files:
        rows, rep = transform.load_jsonl(fp)
        per_file.append(rows)
        reports.append(rep)
        hashes[Path(fp).name] = hashlib.sha256(Path(fp).read_bytes()).hexdigest()[:16]
    all_rows = [r for rows in per_file for r in rows]
    n_syn = sum(transform.is_synthetic(r) for r in all_rows)
    if n_syn and not allow_synthetic:
        raise SystemExit("REFUSED: synthetic data found. Real training needs real baseline data "
                         "(ml/record_baseline.py). For a pipeline test use --allow-synthetic.")
    if n_syn and n_syn != len(all_rows):
        raise SystemExit("REFUSED: real and synthetic windows mixed in one training set")
    if len(all_rows) < MIN_WINDOWS_REAL and not (allow_small or n_syn):
        raise SystemExit(f"REFUSED: {len(all_rows)} windows (< {MIN_WINDOWS_REAL}, about 5.5 h). "
                         "Record more normal activity or pass --allow-small (the thresholds will be weak).")
    train_rows, hold_rows = split_time_ordered(per_file, holdout_frac)
    if len(train_rows) < MIN_WINDOWS_ABSOLUTE or len(hold_rows) < MIN_HOLDOUT_ABSOLUTE:
        raise SystemExit(f"REFUSED: {len(train_rows)} train / {len(hold_rows)} hold-out windows is too few to "
                         f"train or calibrate (need at least {MIN_WINDOWS_ABSOLUTE} / {MIN_HOLDOUT_ABSOLUTE}).")
    pipe = fit(train_rows, seed)
    thr_low, thr_high = calibrate(anomaly(pipe, hold_rows))

    synthetic = bool(n_syn)
    trained_on = (f"SYNTHETIC test data (NOT real activity; pipeline test only), {len(all_rows)} windows"
                  if synthetic else f"{len(files)} baseline file(s), {len(all_rows)} windows, normal activity only")
    meta = ModelMeta(feature_order=list(FEATURE_ORDER), transform="log1p+standard", thr_low=thr_low,
                     thr_high=thr_high, trained_on=trained_on, sklearn_version=sklearn.__version__).model_dump()
    meta.update({"synthetic": synthetic, "trained_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                 "n_train": len(train_rows), "n_holdout": len(hold_rows), "random_state": seed,
                 "n_estimators": 200, "percentiles": [95, 99.9], "numpy_version": np.__version__,
                 "joblib_version": joblib.__version__, "python": platform.python_version(),
                 "source_files": hashes, "watch_dirs": watch_dirs or _sidecar_watch(files),
                 "warnings": _warnings(len(hold_rows), reports)})
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipe, out / "iforest.joblib")
    (out / "meta.json").write_text(json.dumps(meta, indent=2))
    return meta


def _warnings(n_hold: int, reports: list[dict]) -> list[str]:
    w = []
    if n_hold < MIN_HOLDOUT_FOR_P999:
        w.append(f"hold-out has {n_hold} windows: thr_high (99.9th percentile) is close to the maximum")
    if any(r["flagged_dropped"] for r in reports):
        w.append("some windows with canary hits / ransom notes were dropped from the baseline")
    return w


def _sidecar_watch(files: list[str]) -> list:
    sets = set()
    for f in files:
        side = Path(str(f) + ".meta.json")
        if side.exists():
            sets.add(tuple(json.loads(side.read_text()).get("watch_dirs", [])))
    return [list(s) for s in sets]


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Train the RansomGuard Isolation Forest")
    p.add_argument("--data", nargs="+", required=True, help="JSONL files or globs")
    p.add_argument("--out", default="ml/model")
    p.add_argument("--allow-synthetic", action="store_true")
    p.add_argument("--allow-small", action="store_true")
    a = p.parse_args(argv)
    files = sorted({f for pat in a.data for f in glob.glob(pat)})
    if not files:
        print("no data files found", file=sys.stderr)
        return 2
    meta = train(files, a.out, allow_synthetic=a.allow_synthetic, allow_small=a.allow_small)
    print(json.dumps({k: meta[k] for k in ("trained_on", "thr_low", "thr_high", "n_train", "n_holdout",
                                           "sklearn_version", "warnings")}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())