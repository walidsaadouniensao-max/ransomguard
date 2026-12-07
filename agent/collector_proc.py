"""Owner: B. Per-process I/O.

Every 1 s, psutil.process_iter(["pid","create_time","name","exe","cmdline",
"username","io_counters"]) and compute the write_bytes delta per process.
Needs root on Linux to read other users' io_counters.
"""
from common.schemas import ProcRef


def sample() -> list[ProcRef]:
    raise NotImplementedError
