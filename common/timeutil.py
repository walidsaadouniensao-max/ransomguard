"""Shared time helpers. Contract C11: UTC epoch floats, 10 s windows aligned
on multiples of 10 (window_start = floor(ts / 10) * 10)."""
import math
import time

WINDOW_SECONDS = 10


def now_utc() -> float:
    """Current time as UTC epoch seconds (float)."""
    return time.time()


def window_start(ts: float, size: int = WINDOW_SECONDS) -> float:
    """Start of the window that contains ts."""
    return float(math.floor(ts / size) * size)
