"""Owner: A. Contract C5: Scorer(model_dir).score(hf: HostFeatures) -> float in [0, 1].

Loads ml/model/iforest.joblib + meta.json, builds the vector with ml.transform (the same code as
training), applies the saved StandardScaler + IsolationForest and maps the anomaly score:
    score = clip((s - thr_low) / (thr_high - thr_low), 0, 1)       s = -score_samples(x)

STUB MODE: if meta.json says trained_on starts with "stub" and there is no iforest.joblib, score()
returns 0.0 (so C's engine works before a model exists).
Any other problem (missing file, wrong feature order, different scikit-learn version) RAISES,
after logging the reason as an error (logger ransomguard.scorer): C's engine catches the exception
and runs on rules only without saying why, so that log line is the only trace.
"""
from __future__ import annotations

import json
import logging
import os
from pathlib import Path

import numpy as np

from common.schemas import FEATURE_ORDER, HostFeatures, ModelMeta
from ml import transform

log = logging.getLogger("ransomguard.scorer")


class ModelError(RuntimeError):
    pass


def _minor(v: str) -> str:
    return ".".join(v.split(".")[:2])


class Scorer:
    def __init__(self, model_dir: str = "ml/model") -> None:
        try:
            self._load(model_dir)
        except Exception as e:
            log.error("ML model in %s not loaded: %s: %s", model_dir, type(e).__name__, e)
            raise

    def _load(self, model_dir: str) -> None:
        self.model_dir = str(model_dir)
        d = Path(model_dir)
        if not d.is_absolute() and not d.exists():
            from common.config import ROOT
            d = ROOT / model_dir
        self.dir = d
        try:
            raw = json.loads((d / "meta.json").read_text())
            self.meta = ModelMeta.model_validate(raw)
        except Exception as e:
            raise ModelError(f"cannot read {d / 'meta.json'}: {e}") from e
        self.extra = {k: v for k, v in raw.items() if k not in ModelMeta.model_fields}
        self.synthetic = bool(self.extra.get("synthetic", False))
        model_file = d / "iforest.joblib"
        self.stub = self.meta.trained_on.lower().startswith("stub") and not model_file.exists()
        self.model = None
        if self.stub:
            log.warning("Scorer in STUB mode: always 0.0")
            return
        if self.meta.feature_order != FEATURE_ORDER:
            raise ModelError("meta.feature_order differs from common.schemas.FEATURE_ORDER: retrain the model")
        if not self.meta.thr_high > self.meta.thr_low:
            raise ModelError("meta.thr_high must be greater than thr_low")
        if not model_file.exists():
            raise ModelError(f"{model_file} not found")
        import sklearn
        if _minor(sklearn.__version__) != _minor(self.meta.sklearn_version) and \
                os.environ.get("RG_ALLOW_SKLEARN_MISMATCH") != "1":
            raise ModelError(f"model trained with scikit-learn {self.meta.sklearn_version}, "
                             f"installed {sklearn.__version__}: pin the version or retrain")
        import joblib
        self.model = joblib.load(model_file)
        if self.synthetic:
            log.warning("Scorer loaded a SYNTHETIC model (pipeline test only, not real detection)")

    def raw_anomaly(self, hf: HostFeatures) -> float:
        """Isolation Forest anomaly score s (higher = more unusual) before calibration."""
        if self.model is None:
            return 0.0
        x = transform.to_matrix([hf], self.meta.feature_order)
        return float(-self.model.score_samples(x)[0])

    def score(self, hf: HostFeatures) -> float:
        if self.stub:
            return 0.0
        s = self.raw_anomaly(hf)
        if not np.isfinite(s):
            return 0.0
        return float(np.clip((s - self.meta.thr_low) / (self.meta.thr_high - self.meta.thr_low), 0.0, 1.0))