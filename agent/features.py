"""Owner: B. THE feature builder, used for training AND live detection.

Never compute features anywhere else: A's record_baseline.py imports this module
so training and live numbers are identical.
"""
from common.schemas import HostFeatures, ProcRef


def build_window(events: list, proc_samples: list[ProcRef], window_start: float,
                 host_id: str = "victim-ubuntu") -> HostFeatures:
    raise NotImplementedError
