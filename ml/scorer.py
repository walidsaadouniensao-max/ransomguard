"""Owner: A. STUB scorer (day 1): always returns 0.0 so C can integrate early.

Contract C5: Scorer(model_dir).score(hf: HostFeatures) -> float in [0, 1].
A replaces the body on day 3 with the real Isolation Forest:
load ml/model/iforest.joblib + meta.json, build the vector in FEATURE_ORDER,
apply log1p + StandardScaler, and map the anomaly score with thr_low / thr_high:
score = clip((s - thr_low) / (thr_high - thr_low), 0, 1)
"""
from common.schemas import HostFeatures


class Scorer:
    def __init__(self, model_dir: str = "ml/model") -> None:
        self.model_dir = model_dir

    def score(self, hf: HostFeatures) -> float:
        return 0.0
