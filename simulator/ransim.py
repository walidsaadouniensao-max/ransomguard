#!/usr/bin/env python3
"""ransim.py - SAFE ransomware simulator for the RansomGuard lab. Owner: B.

What it does (docs/PLAN.md, B1):
  1. On first use it creates the lab folder (default: testlab/), stamps it with a
     marker file and generates ~300 dummy .docx / .xlsx / .txt files.
  2. It encrypts every regular file in that folder with cryptography.Fernet,
     renames it to <name>.locked and drops README_RESTORE.txt in each folder.
  3. --decrypt restores every file (checked against the SHA-256 manifest) and
     removes the notes.

Safety:
  * The path guard below is applied to EVERY path before it is read or written:
    the path is resolved, symlinks / junctions are refused, and it must stay
    inside --root.
  * --root must be a new/empty folder or a folder that already carries the
    ransim marker. A shallow path (C:\\, /home), your home folder or a folder
    that contains this repository is refused. The agent's canary files
    (config.yaml agent.canary_names) do not count: a folder that holds only
    canaries is treated as empty.
  * The key is kept in <root>/.key, so everything is always reversible.
  * No spreading, persistence, process injection or evasion code.

Modes:
  fast          encrypt as fast as possible
  slow          sleep --delay seconds between files (default 2)
  smb           same as fast, meant for a --root on the mounted SMB share
                (default root /mnt/share/testlab on the Linux victim)
  intermittent  only the first 4 KB of each file is encrypted

Examples (PowerShell, from the repo root, venv active):
  python simulator/ransim.py --root testlab --generate-only
  python simulator/ransim.py --root testlab --mode fast
  python simulator/ransim.py --root testlab --mode slow --delay 2
  python simulator/ransim.py --root testlab --mode intermittent
  python simulator/ransim.py --root testlab --decrypt
"""
from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import io
import json
import os
import random
import struct
import sys
import time
import uuid
import zipfile
from pathlib import Path

from cryptography.fernet import Fernet, InvalidToken

# --------------------------------------------------------------------------- #
# Path guard (written first: everything else goes through it)
# --------------------------------------------------------------------------- #

REPO_ROOT = Path(__file__).resolve().parent.parent


class PathGuardError(ValueError):
    """Raised when a path is outside the lab root or is a link."""


def _is_link(p: Path) -> bool:
    """True for symlinks and, on Windows, NTFS junctions."""
    if p.is_symlink():
        return True
    is_junction = getattr(p, "is_junction", None)  # Python 3.12+
    return bool(is_junction and is_junction())


def resolve_root(root_arg: str | os.PathLike) -> Path:
    """Validate --root and return it as an absolute, resolved Path.

    Refuses: a root that is itself a link, a shallow path (drive root, /home,
    C:\\Users), the user's home folder and any folder that contains this repo.
    """
    raw = Path(root_arg).expanduser()
    if not raw.is_absolute():
        raw = Path.cwd() / raw
    # Refuse links anywhere along the path we are given (before resolving).
    for parent in [raw, *raw.parents]:
        if parent.exists() and _is_link(parent):
            raise PathGuardError(f"refusing root through a link: {parent}")
    root = raw.resolve()
    if len(root.parts) < 3:
        raise PathGuardError(f"refusing shallow root {root}")
    home = Path.home().resolve()
    if root == home or home.is_relative_to(root):
        raise PathGuardError(f"refusing root {root}: it is or contains your home folder")
    if REPO_ROOT.is_relative_to(root):
        raise PathGuardError(f"refusing root {root}: it contains the repository")
    return root


def guard(root: Path, target: str | os.PathLike) -> Path:
    """Return the resolved target if, and only if, it is safely inside root.

    `root` must come from resolve_root(). A relative target is joined to root.
    Rejected: '..' escapes, absolute paths outside root, any symlink/junction
    between root and the target (inclusive), and root itself.
    """
    t = Path(target)
    if not t.is_absolute():
        t = root / t
    # Lexical check first (catches ../ before touching the disk).
    norm = Path(os.path.normpath(t))
    if not norm.is_relative_to(root) or norm == root:
        raise PathGuardError(f"path outside lab root: {target}")
    # No link on the way from root to target.
    cur = norm
    while cur != root:
        if _is_link(cur):
            raise PathGuardError(f"refusing link: {cur}")
        cur = cur.parent
    # Resolved check (defence in depth against anything we missed).
    resolved = norm.resolve()
    if not resolved.is_relative_to(root) or resolved == root:
        raise PathGuardError(f"path resolves outside lab root: {target}")
    return resolved


# --------------------------------------------------------------------------- #
# Lab layout
# --------------------------------------------------------------------------- #

MARKER = ".ransim_root"
MARKER_TEXT = "ransim-lab-v2"
MANIFEST = ".ransim_manifest.json"
KEYFILE = ".key"
EXT_LOCKED = ".locked"
NOTE_NAME = "README_RESTORE.txt"
NOTE_TEXT = (
    "=== RANSOMGUARD LAB SIMULATION ===\n"
    "These dummy files were encrypted by simulator/ransim.py for a detection test.\n"
    "Nothing real was harmed. Restore with:\n"
    "    python simulator/ransim.py --root <this folder> --decrypt\n"
)
INTERNAL = {MARKER, MANIFEST, KEYFILE, NOTE_NAME}

# Encrypted file format:  MAGIC | mode(1) | len(4, big endian) | raw Fernet token | rest
# The token is stored as raw bytes (base64-decoded) so the written data has
# ~8 bits/byte of entropy, like real ransomware output (base64 is only ~6).
MAGIC = b"RGSIM1"
HEADER = struct.Struct(">6scI")
INTERMITTENT_BYTES = 4096

FOLDERS = ["docs", "finance", "hr", "projects", "reports", "archive"]
PREFIXES = ["report", "budget", "invoice", "contract", "minutes", "plan", "notes"]
FILE_TYPES = [".docx", ".xlsx", ".txt"]
WORDS = (
    "budget client contract invoice meeting project report quarter revenue "
    "schedule review team update action plan risk deadline supplier payment "
    "audit policy summary forecast target result analysis draft final"
).split()

MODES = ("fast", "slow", "smb", "intermittent")
DEFAULT_DELAY = {"fast": 0.0, "slow": 2.0, "smb": 0.0, "intermittent": 0.0}
DEFAULT_SMB_ROOT = "/mnt/share/testlab"
# Same names as config.yaml agent.canary_names; used only if the config cannot be read.
DEFAULT_CANARY_NAMES = {".~budget_2026.xlsx", "000_contracts.docx"}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


# --------------------------------------------------------------------------- #
# Dummy file generation (valid .docx / .xlsx so they open in Office)
# --------------------------------------------------------------------------- #

def _sentence(rng: random.Random, n: int) -> str:
    return " ".join(rng.choice(WORDS) for _ in range(n)).capitalize() + "."


def _paragraphs(rng: random.Random, size: int) -> list[str]:
    out, total = [], 0
    while total < size:
        p = " ".join(_sentence(rng, rng.randint(6, 14)) for _ in range(rng.randint(2, 6)))
        out.append(p)
        total += len(p)
    return out


def _xml_escape(s: str) -> str:
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def make_txt(rng: random.Random) -> bytes:
    return "\n\n".join(_paragraphs(rng, rng.randint(2_000, 20_000))).encode()


def make_docx(rng: random.Random) -> bytes:
    body = "".join(
        f"<w:p><w:r><w:t>{_xml_escape(p)}</w:t></w:r></w:p>"
        for p in _paragraphs(rng, rng.randint(2_000, 20_000))
    )
    parts = {
        "[Content_Types].xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/word/document.xml" ContentType="application/'
            'vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>'
        ),
        "_rels/.rels": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/'
            'relationships/officeDocument" Target="word/document.xml"/></Relationships>'
        ),
        "word/document.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            f"<w:body>{body}</w:body></w:document>"
        ),
    }
    return _zip(parts)


def make_xlsx(rng: random.Random) -> bytes:
    rows = []
    for r in range(1, rng.randint(20, 200) + 1):
        a = _xml_escape(rng.choice(WORDS))
        b = rng.randint(10, 99_999)
        c = round(rng.random() * 1000, 2)
        rows.append(
            f'<row r="{r}"><c r="A{r}" t="inlineStr"><is><t>{a}</t></is></c>'
            f'<c r="B{r}"><v>{b}</v></c><c r="C{r}"><v>{c}</v></c></row>'
        )
    ns = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
    parts = {
        "[Content_Types].xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
            '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
            '<Default Extension="xml" ContentType="application/xml"/>'
            '<Override PartName="/xl/workbook.xml" ContentType="application/'
            'vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
            '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/'
            'vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>'
        ),
        "_rels/.rels": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            f'<Relationship Id="rId1" Type="{ns}/officeDocument" Target="xl/workbook.xml"/>'
            "</Relationships>"
        ),
        "xl/workbook.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            f'xmlns:r="{ns}"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>'
        ),
        "xl/_rels/workbook.xml.rels": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            f'<Relationship Id="rId1" Type="{ns}/worksheet" Target="worksheets/sheet1.xml"/>'
            "</Relationships>"
        ),
        "xl/worksheets/sheet1.xml": (
            '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
            '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
            f'<sheetData>{"".join(rows)}</sheetData></worksheet>'
        ),
    }
    return _zip(parts)


def _zip(parts: dict[str, str]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name, content in parts.items():
            z.writestr(zipfile.ZipInfo(name, (2026, 1, 1, 0, 0, 0)), content)
    return buf.getvalue()


MAKERS = {".txt": make_txt, ".docx": make_docx, ".xlsx": make_xlsx}


def generate_files(root: Path, count: int, seed: int, prefix: str = "") -> list[dict]:
    """Write `count` dummy files under root and return manifest entries."""
    rng = random.Random(seed)
    entries = []
    for i in range(count):
        ext = FILE_TYPES[i % len(FILE_TYPES)]
        rel = Path(prefix, rng.choice(FOLDERS), f"{rng.choice(PREFIXES)}_{i:04d}{ext}")
        path = guard(root, rel)
        path.parent.mkdir(parents=True, exist_ok=True)
        data = MAKERS[ext](rng)
        path.write_bytes(data)
        entries.append({"path": rel.as_posix(), "sha256": hashlib.sha256(data).hexdigest()})
    return entries


# --------------------------------------------------------------------------- #
# Lab initialisation
# --------------------------------------------------------------------------- #

def has_marker(root: Path) -> bool:
    m = root / MARKER
    return m.is_file() and not _is_link(m) and m.read_text().strip() == MARKER_TEXT


def init_lab(root: Path, files: int, seed: int, keep: set[str] | None = None) -> bool:
    """Create the lab if needed. Returns True if files were generated now.

    A folder that holds only the agent's canaries counts as empty: the agent may
    have started (and placed them) before the lab was generated.
    """
    if root.exists():
        if not root.is_dir():
            raise PathGuardError(f"{root} is not a folder")
        if has_marker(root):
            return False
        keep = canary_names() if keep is None else set(keep)
        if any(not is_canary_file(c, keep) for c in root.iterdir()):
            raise PathGuardError(
                f"{root} exists, is not empty and has no ransim marker. "
                "Refusing to touch it: use a new folder such as testlab/."
            )
    root.mkdir(parents=True, exist_ok=True)
    guard(root, MARKER).write_text(MARKER_TEXT + "\n")
    guard(root, KEYFILE).write_bytes(Fernet.generate_key())
    entries = generate_files(root, files, seed)
    guard(root, MANIFEST).write_text(json.dumps({"files": entries}, indent=1))
    print(f"[ransim] lab created in {root}: {len(entries)} dummy files, key in {root / KEYFILE}")
    return True


def load_key(root: Path) -> Fernet:
    return Fernet(guard(root, KEYFILE).read_bytes())


def load_canary_names() -> set[str]:
    """Canary names from config.yaml (agent.canary_names), if available."""
    try:
        import yaml

        with open(REPO_ROOT / "config.yaml", encoding="utf-8") as f:
            return set(yaml.safe_load(f)["agent"]["canary_names"])
    except Exception:  # noqa: BLE001 - optional feature
        return set()


def canary_names() -> set[str]:
    """The agent's decoy file names: config.yaml, or the defaults if it cannot be read
    (so canary handling never silently turns off). Shared with benign.py."""
    return load_canary_names() or set(DEFAULT_CANARY_NAMES)


def is_canary_file(path: Path, names: set[str]) -> bool:
    """True for a canary the agent placed: exact name, and not a folder."""
    return path.name in names and not path.is_dir()


def iter_lab_files(root: Path):
    """Yield every regular, non-link file under root (sorted, links skipped)."""
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        d = Path(dirpath)
        dirnames[:] = sorted(n for n in dirnames if not _is_link(d / n))
        for name in sorted(filenames):
            p = d / name
            if d == root and name in INTERNAL:
                continue
            if name == NOTE_NAME or _is_link(p) or not p.is_file():
                continue
            yield guard(root, p)


# --------------------------------------------------------------------------- #
# Encrypt / decrypt
# --------------------------------------------------------------------------- #

def encrypt_bytes(fernet: Fernet, data: bytes, intermittent: bool) -> bytes:
    head, rest = (data[:INTERMITTENT_BYTES], data[INTERMITTENT_BYTES:]) if intermittent else (data, b"")
    raw = base64.urlsafe_b64decode(fernet.encrypt(head))
    mode = b"I" if intermittent else b"F"
    return HEADER.pack(MAGIC, mode, len(raw)) + raw + rest


def decrypt_bytes(fernet: Fernet, blob: bytes) -> bytes:
    magic, _mode, n = HEADER.unpack_from(blob)
    if magic != MAGIC:
        raise InvalidToken
    start = HEADER.size
    token = base64.urlsafe_b64encode(blob[start:start + n])
    return fernet.decrypt(token) + blob[start + n:]


def encrypt_file(root: Path, fernet: Fernet, path: Path, intermittent: bool) -> Path:
    """Overwrite the file in place, then rename to .locked (like real ransomware:
    gives the agent 'modified' + 'renamed with extension change' events)."""
    src = guard(root, path)
    dst = guard(root, src.with_name(src.name + EXT_LOCKED))
    data = src.read_bytes()
    with open(src, "r+b") as f:
        f.write(encrypt_bytes(fernet, data, intermittent))
        f.truncate()
        f.flush()
        os.fsync(f.fileno())
    os.replace(src, dst)
    return dst


def run_attack(root: Path, mode: str, delay: float | None = None, limit: int = 0,
               avoid_canary: bool = False) -> dict:
    fernet = load_key(root)
    pause = DEFAULT_DELAY[mode] if delay is None else delay
    canaries = canary_names() if avoid_canary else set()
    intermittent = mode == "intermittent"

    start = time.time()
    count = 0
    noted: set[Path] = set()
    for path in iter_lab_files(root):
        if path.name.endswith(EXT_LOCKED) or path.name in canaries:
            continue
        try:
            encrypt_file(root, fernet, path, intermittent)
        except PermissionError as exc:
            # e.g. a file owned by another user (old root-owned canaries); real
            # ransomware skips what it cannot write, so do the same.
            print(f"[ransim] warning: skipped {path} ({exc.strerror})")
            continue
        count += 1
        if path.parent not in noted:
            guard(root, path.parent / NOTE_NAME).write_text(NOTE_TEXT)
            noted.add(path.parent)
        if limit and count >= limit:
            break
        if pause:
            time.sleep(pause)
    end = time.time()
    return {"mode": mode, "files": count, "start_ts": start, "end_ts": end}


def run_decrypt(root: Path) -> dict:
    fernet = load_key(root)
    restored = problems = 0
    for path in list(iter_lab_files(root)):
        blob = path.read_bytes()
        if not blob.startswith(MAGIC):
            continue
        try:
            data = decrypt_bytes(fernet, blob)
        except (InvalidToken, struct.error):
            print(f"[ransim] warning: cannot decrypt {path}")
            problems += 1
            continue
        name = path.name[: -len(EXT_LOCKED)] if path.name.endswith(EXT_LOCKED) else path.name
        dst = guard(root, path.with_name(name))
        # Rewrite in place, then rename. Opening an existing file with "wb" fails
        # on Windows when it has the HIDDEN attribute (the agent's canaries).
        with open(path, "r+b") as f:
            f.write(data)
            f.truncate()
        if dst != path:
            if os.name == "nt" and dst.exists():  # clear hidden/read-only before replacing
                import ctypes
                ctypes.windll.kernel32.SetFileAttributesW(str(dst), 0x80)  # FILE_ATTRIBUTE_NORMAL
            os.replace(path, dst)  # also replaces a canary the agent re-created
        restored += 1
    for note in root.rglob(NOTE_NAME):
        if not _is_link(note):
            guard(root, note).unlink()
    # Verify against the manifest written at generation time.
    mismatched = verify_manifest(root)
    problems += len(mismatched)
    for rel in mismatched:
        print(f"[ransim] warning: {rel} does not match its original hash")
    return {"restored": restored, "problems": problems}


def verify_manifest(root: Path) -> list[str]:
    """Return the manifest entries whose current SHA-256 differs (or are missing)."""
    mp = root / MANIFEST
    if not mp.is_file():
        return []
    bad = []
    for e in json.loads(mp.read_text())["files"]:
        p = guard(root, e["path"])
        if not p.is_file() or sha256_file(p) != e["sha256"]:
            bad.append(e["path"])
    return bad


def log_run(log_path: str, row: dict) -> None:
    """Append ground truth for eval/run_eval.py (UTC epoch floats, contract style)."""
    lp = Path(log_path)
    lp.parent.mkdir(parents=True, exist_ok=True)
    new = not lp.exists()
    cols = ["run_id", "mode", "start_ts", "end_ts", "files", "pid", "root"]
    with open(lp, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        if new:
            w.writeheader()
        w.writerow({k: row.get(k, "") for k in cols})


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="RansomGuard lab ransomware simulator (dummy files only)")
    p.add_argument("--root", default=None,
                   help="lab folder (default testlab, or /mnt/share/testlab in smb mode)")
    p.add_argument("--mode", choices=MODES, default="fast")
    p.add_argument("--delay", type=float, default=None, help="seconds between files (slow default 2)")
    p.add_argument("--decrypt", action="store_true", help="restore every file and remove the notes")
    p.add_argument("--generate-only", action="store_true", help="create the lab files and stop")
    p.add_argument("--files", type=int, default=300, help="dummy files to generate (first run)")
    p.add_argument("--seed", type=int, default=42)
    p.add_argument("--limit", type=int, default=0, help="stop after N files (0 = all)")
    p.add_argument("--avoid-canary", action="store_true",
                   help="skip files named like config.yaml agent.canary_names")
    p.add_argument("--run-id", default=None)
    p.add_argument("--log", default="data/ransim_runs.csv", help="ground-truth CSV log")
    return p


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    root_arg = a.root or (DEFAULT_SMB_ROOT if a.mode == "smb" else "testlab")
    try:
        root = resolve_root(root_arg)
        if a.decrypt:
            if not has_marker(root):
                raise PathGuardError(f"{root} is not a ransim lab (no marker)")
            r = run_decrypt(root)
            print(f"[ransim] restored {r['restored']} files, {r['problems']} problems")
            return 1 if r["problems"] else 0
        init_lab(root, a.files, a.seed)
        if a.generate_only:
            return 0
        r = run_attack(root, a.mode, a.delay, a.limit, a.avoid_canary)
        if r["files"] == 0:
            print("[ransim] nothing to encrypt: the lab is already encrypted. "
                  f"Run: python simulator/ransim.py --root {root_arg} --decrypt", file=sys.stderr)
            return 1
    except PathGuardError as e:
        print(f"[ransim] REFUSED: {e}", file=sys.stderr)
        return 2
    r.update(run_id=a.run_id or uuid.uuid4().hex[:8], pid=os.getpid(), root=str(root))
    log_run(a.log, r)
    print(f"[ransim] run {r['run_id']} ({a.mode}): {r['files']} files encrypted "
          f"in {r['end_ts'] - r['start_ts']:.1f}s. Undo: --root {root_arg} --decrypt")
    return 0


if __name__ == "__main__":
    sys.exit(main())
