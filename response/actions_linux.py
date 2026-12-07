"""Owner: A. Process control and isolation on Linux (psutil + nftables)."""
from common.schemas import ProcRef


def suspend(p: ProcRef) -> None:
    raise NotImplementedError


def resume(p: ProcRef) -> None:
    raise NotImplementedError


def kill(p: ProcRef) -> None:
    raise NotImplementedError
