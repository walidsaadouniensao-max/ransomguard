"""Owner: A. Every action goes through check() first.

Never touch: PID 0/1, the agent itself, its parent, the protected list in config.
Verify (pid, create_time) before acting (stale target => refuse).
If exe is an interpreter, the thing to quarantine is the script in cmdline.
"""
from typing import Optional

from common.schemas import ProcRef


def check(target: ProcRef, cfg: dict) -> Optional[str]:
    """Return a refusal reason, or None if the action is allowed."""
    raise NotImplementedError
