"""Owner: A. Quarantine = MOVE + LOCK, never delete.

Evidence goes to quarantine/<alert_id>/:
  process.json       ProcRef + parent tree, open files, connections (taken while the process was alive)
  files_touched.txt  files the process had open / files changed in the watched folders
  sha256.txt         SHA-256 of the binary and of the script
  quarantined/<sha12>_<name>   the moved file with permissions removed (Linux chmod 000;
                               Windows icacls /inheritance:r /deny *S-1-1-0:(RX))
  manifest.json      where each file came from, so release_quarantine() can put it back

Why a snapshot: the ladder is suspend -> kill -> quarantine, so the process is already dead
when quarantine runs. snapshot_process() runs at the first action (suspend or kill), keyed by
(pid, create_time) under quarantine/_snapshots/, and quarantine() reads it.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import time
from pathlib import Path
from typing import Callable, Optional

import psutil

from common.config import ROOT
from common.schemas import ProcRef
from response import safety
from response.safety import ActionRefused

log = logging.getLogger("ransomguard.quarantine")

MAX_HASH_BYTES = 200 * 1024 * 1024
MAX_TOUCHED = 2000
_SAFE_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")

Runner = Callable[[list[str]], subprocess.CompletedProcess]


def _real_runner(cmd: list[str]) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, timeout=30)


def quarantine_root(cfg: Optional[dict]) -> Path:
    d = Path(safety.response_cfg(cfg).get("quarantine_dir", "quarantine"))
    return d if d.is_absolute() else ROOT / d


def evidence_dir(alert_id: str, cfg: Optional[dict], create: bool = False) -> Path:
    if not _SAFE_ID.match(alert_id or ""):  # alert_id comes from the network: never trust it as a path
        raise ActionRefused(f"unsafe alert_id {alert_id!r}")
    d = quarantine_root(cfg) / alert_id
    if create:
        d.mkdir(parents=True, exist_ok=True)
        if os.name != "nt":
            os.chmod(d, 0o700)
    return d


def sha256_file(path: Path) -> Optional[str]:
    try:
        if path.stat().st_size > MAX_HASH_BYTES:
            return None
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
        return h.hexdigest()
    except OSError:
        return None


# ---------- live snapshot ----------
def _snap_path(target: ProcRef, cfg: Optional[dict]) -> Path:
    return quarantine_root(cfg) / "_snapshots" / f"{target.pid}_{int(target.create_time)}.json"


def _guard(fn, default=None):
    try:
        return fn()
    except (psutil.Error, OSError):
        return default


def snapshot_process(target: ProcRef, cfg: Optional[dict] = None) -> Optional[dict]:
    """Collect what only a live process can tell us. Returns None if it is not alive/identical.
    Never overwrites an older snapshot of the same process."""
    path = _snap_path(target, cfg)
    if path.exists():
        try:
            return json.loads(path.read_text())
        except (OSError, ValueError):
            log.warning("unreadable snapshot %s: taking a new one", path)
    try:
        proc = safety.live_process(target)
    except ActionRefused:
        return None
    chain, p = [], proc
    for _ in range(8):
        p = _guard(p.parent)
        if p is None:
            break
        chain.append({"pid": p.pid, "name": _guard(p.name), "cmdline": _guard(p.cmdline, []),
                      "create_time": _guard(p.create_time)})
    conns = []
    net_conns = getattr(proc, "net_connections", None) or proc.connections  # psutil >= 6 / older
    for c in _guard(lambda: net_conns(kind="inet"), []):
        conns.append({"laddr": f"{c.laddr.ip}:{c.laddr.port}" if c.laddr else None,
                      "raddr": f"{c.raddr.ip}:{c.raddr.port}" if c.raddr else None, "status": c.status})
    snap = {
        "taken_at": time.time(),
        "target": target.model_dump(mode="json"),
        "live": {"exe": _guard(proc.exe), "cwd": _guard(proc.cwd), "status": _guard(proc.status),
                 "cmdline": _guard(proc.cmdline, []), "username": _guard(proc.username),
                 "ppid": _guard(proc.ppid)},
        "parents": chain,
        "open_files": [f.path for f in _guard(proc.open_files, [])][:MAX_TOUCHED],
        "connections": conns,
    }
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(snap, indent=2))
    except OSError as e:  # keep the live data in memory: the caller still writes the evidence
        log.warning("cannot save snapshot %s: %s", path, e)
    return snap


def load_snapshot(target: ProcRef, cfg: Optional[dict] = None) -> Optional[dict]:
    p = _snap_path(target, cfg)
    try:
        return json.loads(p.read_text())
    except (OSError, ValueError):
        return None


def recent_files(dirs: list[str], since: float, limit: int = MAX_TOUCHED, budget_s: float = 3.0) -> list[str]:
    """Files under dirs modified since `since` (best effort, bounded in count and time)."""
    out, t0 = [], time.time()
    for d in dirs:
        for dirpath, _dn, files in os.walk(d):
            for f in files:
                fp = os.path.join(dirpath, f)
                try:
                    if os.lstat(fp).st_mtime >= since:
                        out.append(fp)
                except OSError:
                    continue
                if len(out) >= limit or time.time() - t0 > budget_s:
                    return out
    return out


def write_evidence(target: ProcRef, alert_id: str, cfg: Optional[dict], files_touched: Optional[list[str]] = None,
                   snapshot: Optional[dict] = None) -> Path:
    """Write process.json (once), files_touched.txt and sha256.txt. Returns the evidence folder."""
    d = evidence_dir(alert_id, cfg, create=True)
    snap = snapshot or load_snapshot(target, cfg)
    pj = d / "process.json"
    if not pj.exists():
        data = {"alert_id": alert_id, "written_at": time.time(), "process": target.model_dump(mode="json"),
                "live_data_available": snap is not None}
        if snap:
            data.update({k: snap[k] for k in ("live", "parents", "open_files", "connections", "taken_at")})
        pj.write_text(json.dumps(data, indent=2))
    cwd = (snap or {}).get("live", {}).get("cwd")
    files = list(dict.fromkeys((snap or {}).get("open_files", []) + (files_touched or [])))[:MAX_TOUCHED]
    if files or not (d / "files_touched.txt").exists():
        (d / "files_touched.txt").write_text("\n".join(files) + ("\n" if files else ""))
    lines = []
    for label, p in _hash_targets(target, cfg, cwd):
        h = sha256_file(p)
        lines.append(f"{h or 'UNHASHED(too large or unreadable)'}  {label}  {p}")
    (d / "sha256.txt").write_text("\n".join(lines) + ("\n" if lines else ""))
    return d


def _hash_targets(target: ProcRef, cfg: Optional[dict], cwd: Optional[str]):
    exe = target.exe
    if exe and Path(exe).is_file():
        yield "binary", Path(exe)
    path, _why = safety.quarantine_target_path(target, cfg, cwd)
    if path is not None and (not exe or str(path) != exe):
        yield "script", path


# ---------- lock / unlock ----------
def lock_commands(path: Path) -> list[list[str]]:
    return [["icacls", str(path), "/inheritance:r", "/deny", "*S-1-1-0:(RX)"]]


def unlock_commands(path: Path) -> list[list[str]]:
    return [["icacls", str(path), "/remove:d", "*S-1-1-0"], ["icacls", str(path), "/inheritance:e"]]


def _lock(path: Path, runner: Optional[Runner]) -> None:
    if os.name == "nt":
        for c in lock_commands(path):
            r = (runner or _real_runner)(c)
            if r.returncode != 0:
                raise RuntimeError(f"icacls failed: {(r.stdout or r.stderr).strip()[:200]}")
    else:
        os.chmod(path, 0o000)


def _unlock(path: Path, mode: int, runner: Optional[Runner]) -> None:
    if os.name == "nt":
        for c in unlock_commands(path):
            (runner or _real_runner)(c)
    else:
        os.chmod(path, mode)


def _move(src: Path, dst: Path) -> None:
    """Move without ever losing the file: same disk = rename; otherwise copy, verify, then remove source."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.rename(src, dst)
        return
    except OSError:
        pass
    shutil.copy2(src, dst)
    if sha256_file(src) != sha256_file(dst):
        dst.unlink(missing_ok=True)
        raise RuntimeError("copy verification failed, original left in place")
    src.unlink()


# ---------- public API (plan signatures) ----------
def quarantine(target: ProcRef, alert_id: str, files_touched: list[str], *, cfg: Optional[dict] = None,
               dry_run: bool = False, runner: Optional[Runner] = None) -> str:
    """Collect evidence, move the binary/script into quarantine/<alert_id>/ and lock it.
    Returns the evidence folder path. Raises ActionRefused if safety says no."""
    why = safety.check(target, cfg, require_live=False)
    if why:
        raise ActionRefused(why)
    snap = load_snapshot(target, cfg) or snapshot_process(target, cfg)
    cwd = (snap or {}).get("live", {}).get("cwd")
    path, reason = safety.quarantine_target_path(target, cfg, cwd)
    manifest = _read_manifest(evidence_dir(alert_id, cfg))
    active = [i for i in manifest["items"] if not i.get("released")]
    # Idempotent: a redelivered action finds the file already moved (so the script is no longer
    # where the cmdline says). Return before rewriting the evidence, which would lose its hash.
    if active and (path is None or any(i["original_path"] == str(path) for i in active)):
        return str(evidence_dir(alert_id, cfg))
    d = write_evidence(target, alert_id, cfg, files_touched, snap)
    if path is None:
        _note(d, f"nothing moved: {reason}")
        return str(d)
    if not path.is_file():
        _note(d, f"nothing moved: {path} no longer exists")
        return str(d)
    sha = sha256_file(path) or "unhashed"
    dst = d / "quarantined" / f"{sha[:12]}_{path.name}"
    mode = path.stat().st_mode & 0o7777
    if dry_run:
        _note(d, f"DRY-RUN: would move {path} -> {dst} and lock it")
        return str(d)
    _move(path, dst)
    _lock(dst, runner)
    manifest["items"].append({"original_path": str(path), "quarantined_path": str(dst), "sha256": sha,
                              "mode": mode, "moved_at": time.time(), "released": False})
    _write_manifest(d, manifest)
    return str(d)


def release_quarantine(alert_id: str, *, cfg: Optional[dict] = None, runner: Optional[Runner] = None) -> list[str]:
    """Put every quarantined file of this alert back where it came from. Never overwrites.
    Returns the restored paths (empty if nothing was quarantined). Evidence is kept."""
    d = evidence_dir(alert_id, cfg)
    manifest = _read_manifest(d)
    restored = []
    for item in manifest["items"]:
        if item.get("released"):
            continue
        src, dst = Path(item["quarantined_path"]), Path(item["original_path"])
        if dst.exists():
            raise ActionRefused(f"cannot restore: {dst} already exists")
        if not src.exists():
            raise ActionRefused(f"quarantined file missing: {src}")
        _unlock(src, 0o600, runner)
        _move(src, dst)
        _unlock(dst, item.get("mode", 0o644), runner)
        item["released"] = True
        item["released_at"] = time.time()
        restored.append(str(dst))
    if restored:
        _write_manifest(d, manifest)
    return restored


def _read_manifest(d: Path) -> dict:
    try:
        return json.loads((d / "manifest.json").read_text())
    except (OSError, ValueError):
        return {"items": []}


def _write_manifest(d: Path, m: dict) -> None:
    (d / "manifest.json").write_text(json.dumps(m, indent=2))


def _note(d: Path, text: str) -> None:
    with open(d / "notes.txt", "a", encoding="utf-8") as f:
        f.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')}  {text}\n")

def read_notes(d: Path) -> list[str]:
    """The texts of notes.txt (timestamps removed), oldest first; [] if there are none."""
    try:
        with open(Path(d) / "notes.txt", encoding="utf-8") as f:
            return [line.rstrip("\n").split("  ", 1)[-1] for line in f if line.strip()]
    except OSError:
        return []


def active_items(d: Path) -> list[dict]:
    """Manifest entries that are still in quarantine (not released)."""
    return [i for i in _read_manifest(Path(d))["items"] if not i.get("released")]
