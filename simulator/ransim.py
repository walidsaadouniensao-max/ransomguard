#!/usr/bin/env python3
"""ransim.py - ransomware SIMULATOR for an isolated detection lab.

NOTE (starter, owner B): tested standalone. Align it with docs/PLAN.md before use:
--root testlab/, extension .locked, modes fast|slow|smb|intermittent, --decrypt.
Fernet output is base64 (entropy ~6), so write raw bytes if you want the entropy feature to fire.

It only touches decoy files that it created itself with `setup`. It refuses to
run on any directory that does not carry its marker file, never follows
symlinks out of the root, and every encrypted file can be restored with
`decrypt`. It has no spreading, persistence or evasion features.

Usage:
  python3 ransim.py setup   --root /srv/share/decoys --files 300 --canaries 3
  python3 ransim.py run     --root /srv/share/decoys --mode fast
  python3 ransim.py run     --root /srv/share/decoys --mode slow --delay 3
  python3 ransim.py run     --root /srv/share/decoys --avoid-canary
  python3 ransim.py decrypt --root /srv/share/decoys

Remote (SMB) attack: mount the share on the attacker, then point --root at it:
  mount -t cifs //FILESERVER/share /mnt/share -o username=USER,password=PASS
  python3 ransim.py run --root /mnt/share/decoys --mode fast
"""
import argparse
import csv
import hashlib
import json
import os
import random
import sys
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

DEFAULT_ROOT = "/srv/share/decoys"
MARKER = ".ransim_root"
MARKER_TEXT = "ransim-lab-decoys-v1"
MANIFEST = ".ransim_manifest.json"
KEYFILE = ".ransim_key"
EXT_LOCKED = ".lockd"
NOTE_NAME = "README_RESTORE.txt"
NOTE_TEXT = (
    "THIS IS A LAB SIMULATION.\n"
    "The decoy files in this folder were encrypted by ransim.py.\n"
    "Restore them with: python3 ransim.py decrypt --root <root>\n"
)
FOLDERS = ["docs", "finance", "hr", "projects", "reports", "archive"]
PREFIXES = ["report", "budget", "invoice", "contract", "minutes", "plan", "notes"]
EXTENSIONS = [".docx", ".xlsx", ".txt", ".pdf", ".pptx", ".csv"]


def die(msg):
    sys.exit(f"ransim: {msg}")


def now_utc():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def resolve_root(arg):
    root = Path(arg).expanduser().resolve()
    if len(root.parts) < 4:
        die(f"refusing shallow path {root} (use something like /srv/share/decoys)")
    return root


def require_marker(root):
    marker = root / MARKER
    ok = (
        marker.is_file()
        and not marker.is_symlink()
        and marker.read_text().strip() == MARKER_TEXT
    )
    if not ok:
        die(f"{root} has no ransim marker; run `setup` first. Refusing to touch it.")


def inside(root, path):
    """True only for non-symlink paths that stay under root."""
    if path.is_symlink():
        return False
    try:
        path.resolve().relative_to(root)
    except ValueError:
        return False
    return True


def load_manifest(root):
    mp = root / MANIFEST
    if not mp.is_file():
        die("manifest missing; run `setup` first.")
    return json.loads(mp.read_text())


def make_text(rng, size):
    words = []
    total = 0
    while total < size:
        w = "".join(rng.choices("abcdefghijklmnopqrstuvwxyz", k=rng.randint(3, 9)))
        words.append(w)
        total += len(w) + 1
    return " ".join(words).encode()


def write_decoy(root, rel, rng, canary):
    path = root / rel
    if not inside(root, path):
        die(f"refusing to write outside root: {rel}")
    path.parent.mkdir(parents=True, exist_ok=True)
    data = make_text(rng, rng.randint(2000, 20000))
    path.write_bytes(data)
    return {"path": rel, "sha256": sha256(data), "canary": canary}


def cmd_setup(a):
    root = resolve_root(a.root)
    if root.exists() and any(root.iterdir()) and not (root / MARKER).exists():
        die("directory exists, is not empty and has no ransim marker; refusing.")
    root.mkdir(parents=True, exist_ok=True)
    (root / MARKER).write_text(MARKER_TEXT + "\n")
    keyfile = root / KEYFILE
    keyfile.write_bytes(Fernet.generate_key())
    keyfile.chmod(0o600)

    rng = random.Random(a.seed)
    entries = []
    for i in range(a.files):
        rel = f"{rng.choice(FOLDERS)}/{rng.choice(PREFIXES)}_{i:04d}{rng.choice(EXTENSIONS)}"
        entries.append(write_decoy(root, rel, rng, False))
    for i in range(a.canaries):
        rel = f"{FOLDERS[i % len(FOLDERS)]}/zz_canary_{i:02d}.docx"
        entries.append(write_decoy(root, rel, rng, True))

    (root / MANIFEST).write_text(json.dumps({"files": entries}, indent=1))
    print(f"setup done: {a.files} decoys + {a.canaries} canaries in {root}")


def cmd_run(a):
    root = resolve_root(a.root)
    require_marker(root)
    manifest = load_manifest(root)
    fernet = Fernet((root / KEYFILE).read_bytes())
    delay = a.delay if a.delay is not None else (3.0 if a.mode == "slow" else 0.0)

    entries = [e for e in manifest["files"] if not (a.avoid_canary and e["canary"])]
    entries.sort(key=lambda e: e["path"])
    if a.limit:
        entries = entries[: a.limit]

    run_id = a.run_id or uuid.uuid4().hex[:8]
    start = now_utc()
    count = 0
    noted = set()
    for e in entries:
        src = root / e["path"]
        dst = src.with_name(src.name + EXT_LOCKED)
        if not (src.is_file() and inside(root, src) and inside(root, dst)):
            continue
        enc = fernet.encrypt(src.read_bytes())
        with open(dst, "wb") as f:
            f.write(enc)
            f.flush()
            os.fsync(f.fileno())
        os.remove(src)
        count += 1
        if src.parent not in noted:
            (src.parent / NOTE_NAME).write_text(NOTE_TEXT)
            noted.add(src.parent)
        if delay:
            time.sleep(delay)
    end = now_utc()

    new_log = not Path(a.log).exists()
    with open(a.log, "a", newline="") as f:
        w = csv.writer(f)
        if new_log:
            w.writerow(["run_id", "mode", "start_utc", "end_utc", "files", "root"])
        w.writerow([run_id, a.mode, start, end, count, str(root)])
    print(f"run {run_id} ({a.mode}): {count} files encrypted, {start} -> {end}")


def cmd_decrypt(a):
    root = resolve_root(a.root)
    require_marker(root)
    manifest = load_manifest(root)
    fernet = Fernet((root / KEYFILE).read_bytes())
    restored = bad = 0
    for e in manifest["files"]:
        src = root / e["path"]
        locked = src.with_name(src.name + EXT_LOCKED)
        if not (locked.is_file() and inside(root, locked) and inside(root, src)):
            continue
        try:
            data = fernet.decrypt(locked.read_bytes())
        except InvalidToken:
            print(f"warning: cannot decrypt {locked}")
            bad += 1
            continue
        if sha256(data) != e["sha256"]:
            print(f"warning: checksum mismatch for {e['path']}")
            bad += 1
        src.write_bytes(data)
        os.remove(locked)
        restored += 1
    for note in root.rglob(NOTE_NAME):
        if inside(root, note):
            note.unlink()
    print(f"restored {restored} files, {bad} problems")


def main():
    p = argparse.ArgumentParser(description="Lab ransomware simulator (decoy files only)")
    sub = p.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("setup", help="create decoy files, canaries, key and manifest")
    s.add_argument("--root", default=DEFAULT_ROOT)
    s.add_argument("--files", type=int, default=300)
    s.add_argument("--canaries", type=int, default=3)
    s.add_argument("--seed", type=int, default=42)
    s.set_defaults(func=cmd_setup)

    r = sub.add_parser("run", help="encrypt the decoy files")
    r.add_argument("--root", default=DEFAULT_ROOT)
    r.add_argument("--mode", choices=["fast", "slow"], default="fast")
    r.add_argument("--delay", type=float, default=None, help="seconds between files")
    r.add_argument("--limit", type=int, default=0, help="stop after N files")
    r.add_argument("--avoid-canary", action="store_true", help="skip canary files")
    r.add_argument("--run-id", default=None)
    r.add_argument("--log", default="ransim_runs.csv", help="ground-truth run log (CSV)")
    r.set_defaults(func=cmd_run)

    d = sub.add_parser("decrypt", help="restore all files and remove ransom notes")
    d.add_argument("--root", default=DEFAULT_ROOT)
    d.set_defaults(func=cmd_decrypt)

    a = p.parse_args()
    a.func(a)


if __name__ == "__main__":
    main()
