"""Owner: B. Canary files (B2.4).

Places hidden decoy files (config agent.canary_names, e.g. ".~budget_2026.xlsx"
and "000_contracts.docx") in each watched dir. Their names sort first, so a
ransomware that walks a folder in order hits them early. Any event on a canary
(modified, deleted, renamed, re-created) is a very strong signal (rule score 0.95).

  place(watch_dirs, names) -> list of canary paths (creates missing ones)
  is_canary(path, names)   -> True if the path is (or was renamed from) a canary

The agent must start the file watcher AFTER place(), or ignore its own
re-creation events (see agent/main.py on day 3), or it would flag itself.
"""
from __future__ import annotations

import ctypes
import io
import logging
import os
import zipfile
from pathlib import Path

log = logging.getLogger("ransomguard.agent.canary")

FILE_ATTRIBUTE_HIDDEN = 0x2


def _content(name: str) -> bytes:
    """Plausible content: a small zip for Office files, text otherwise."""
    text = (f"{Path(name).stem} - CONFIDENTIAL\nQ1 total: 184 220 EUR\nQ2 total: 201 905 EUR\n"
            "Approved by finance. Do not distribute.\n")
    if name.lower().endswith((".docx", ".xlsx", ".pptx")):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr(zipfile.ZipInfo("[Content_Types].xml", (2026, 1, 1, 0, 0, 0)),
                       '<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/'
                       'package/2006/content-types"/>')
            z.writestr(zipfile.ZipInfo("docProps/core.xml", (2026, 1, 1, 0, 0, 0)), text)
        return buf.getvalue()
    return text.encode()


def _match_owner(path: Path, folder: Path) -> None:
    """On Linux the agent runs as root, so a new canary would be owned by root
    and read-only for the folder's user. Real ransomware (and ransim) runs as that
    user, would get PermissionError on the canary and skip it, so the trap would
    never fire. Give the canary to the folder's owner, like any other file there.
    Also repairs root-owned canaries left by older versions of the agent."""
    if os.name != "posix" or os.geteuid() != 0:
        return
    try:
        want, have = folder.stat(), path.stat()
        if (have.st_uid, have.st_gid) != (want.st_uid, want.st_gid):
            os.chown(path, want.st_uid, want.st_gid)
    except OSError as exc:
        log.warning("canary: cannot set owner of %s: %s", path, exc)


def _hide(path: Path) -> None:
    """Dot-names are already hidden on Linux; on Windows set the hidden attribute."""
    if os.name == "nt":
        try:
            ctypes.windll.kernel32.SetFileAttributesW(str(path), FILE_ATTRIBUTE_HIDDEN)
        except (AttributeError, OSError):
            pass


def place(watch_dirs: list[str], names: list[str]) -> list[str]:
    """Create every missing canary in every existing watched dir. Idempotent.

    Existing canaries are left untouched (rewriting them would fire events).
    Call it again after a release to re-create the ones the attack destroyed.
    """
    placed = []
    for d in watch_dirs:
        folder = Path(d).expanduser()
        if not folder.is_dir():
            log.warning("canary: %s does not exist, skipped", folder)
            continue
        for name in names:
            p = folder / name
            if p.is_symlink():
                log.warning("canary: %s is a symlink, skipped", p)
                continue
            if not p.exists():
                p.write_bytes(_content(name))
                _hide(p)
                log.info("canary placed: %s", p)
            _match_owner(p, folder)
            placed.append(str(p))
    return placed


def is_canary(path: str | None, names: list[str]) -> bool:
    """True if the file name is a canary name, also after an appended extension
    (000_contracts.docx.locked) since ransomware usually keeps the old name."""
    if not path:
        return False
    base = os.path.basename(path).lower()
    return any(base == n.lower() or base.startswith(n.lower() + ".") for n in names)


def event_hits_canary(event, names: list[str]) -> bool:
    """True if a FileEvent touches a canary (source or destination of a rename)."""
    return is_canary(event.path, names) or is_canary(event.dest_path, names)
