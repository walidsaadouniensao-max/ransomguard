"""Owner: C. Zeek logs -> NetFeatures.

Tails smb_files.log, dns.log, conn.log (JSON) and aggregates per (host_ip, 10 s window).
SMB::FILE_WRITE / FILE_RENAME / FILE_DELETE map to smb_write_ops / rename / delete.
"""
from common.schemas import NetFeatures


def build_window(events: list[dict], host_ip: str, window_start: float) -> NetFeatures:
    raise NotImplementedError
