"""Owner: A. THE feature-vector code for the model. Used by training AND by the live Scorer.

HostFeatures -> numbers in FEATURE_ORDER (frozen in common/schemas.py) -> log1p.
StandardScaler lives inside the saved sklearn pipeline, so the same fitted scaler is applied
in training and in live scoring. Never build the vector anywhere else.
"""
from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Iterable, Optional, Union

import numpy as np

from common.schemas import FEATURE_ORDER, HostFeatures

SYNTHETIC_MARK = "SYNTHETIC"


def feature_row(hf: Union[HostFeatures, dict], order: Optional[list[str]] = None) -> list[float]:
    """One window -> list of floats in `order` (default FEATURE_ORDER). Non-finite/negative -> 0."""
    order = FEATURE_ORDER if order is None else order
    get = (lambda k: getattr(hf, k)) if isinstance(hf, HostFeatures) else (lambda k: hf[k])
    out = []
    for name in order:
        v = float(get(name))
        out.append(v if math.isfinite(v) and v > 0 else 0.0)
    return out


def to_matrix(rows: Iterable[Union[HostFeatures, dict]], order: Optional[list[str]] = None) -> np.ndarray:
    """Windows -> log1p-transformed matrix (n, len(order)). The scaler is applied by the pipeline."""
    data = [feature_row(r, order) for r in rows]
    if not data:
        return np.zeros((0, len(order or FEATURE_ORDER)))
    return np.log1p(np.asarray(data, dtype=float))


def is_synthetic(hf: HostFeatures) -> bool:
    return hf.agent_version.startswith(SYNTHETIC_MARK) or hf.host_id.upper().startswith(SYNTHETIC_MARK)


def load_jsonl(path: Union[str, Path], *, drop_attack_flags: bool = True) -> tuple[list[HostFeatures], dict]:
    """Read one baseline file. Drops windows with canary hits or a ransom note (a baseline must
    be NORMAL activity) and bad lines; returns (rows, report)."""
    rows: list[HostFeatures] = []
    rep = {"file": str(path), "lines": 0, "bad": 0, "flagged_dropped": 0}
    with open(path, encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            rep["lines"] += 1
            try:
                hf = HostFeatures.model_validate(json.loads(line))
            except Exception:
                rep["bad"] += 1
                continue
            if drop_attack_flags and (hf.canary_hits > 0 or hf.ransom_note_seen):
                rep["flagged_dropped"] += 1
                continue
            rows.append(hf)
    rep["kept"] = len(rows)
    return rows, rep