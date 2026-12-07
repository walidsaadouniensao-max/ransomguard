"""Owner: A. Quarantine = MOVE + LOCK, never delete.

Evidence goes to quarantine/<alert_id>/: process.json, files_touched.txt, SHA-256,
and the moved file with permissions removed (chmod 000).
"""
from common.schemas import ProcRef


def quarantine(target: ProcRef, alert_id: str, files_touched: list[str]) -> str:
    """Return the evidence folder path."""
    raise NotImplementedError


def release_quarantine(alert_id: str) -> None:
    raise NotImplementedError
