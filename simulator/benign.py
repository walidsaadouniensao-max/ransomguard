#!/usr/bin/env python3
"""benign.py - normal-activity generator (hard negatives). Owner: B.

Produces busy but legitimate file activity so we can measure false positives
(docs/PLAN.md, B1.2 and eval/scenarios.yaml). Each profile looks a bit like
ransomware on one feature, but never on all of them:

  office    Word/Excel-style saves: write a temp file, then replace the
            original (many modifies + renames, compressed .docx = high entropy)
  compress  zip / tar.gz of the whole corpus (lots of reads, high-entropy writes)
  backup    full copy of the corpus (robocopy on Windows, rsync on Linux,
            shutil.copytree otherwise)
  copy      mass "photo import": copy many high-entropy .jpeg files and rename
            them to .jpg (extension changes, but no ransom note, no canary)

Like ransim.py it only works inside its own lab folder (default benignlab/),
uses the same path guard, and refuses a non-empty folder without its marker.

The agent puts its canary files (config.yaml agent.canary_names) in every folder
it watches, benignlab/ included, and treats any touch on one as ransomware.
So benign.py never deletes them (--clean keeps them) and ignores them when it
checks that a new lab folder is empty.

Examples (PowerShell, from the repo root, venv active):
  python simulator/benign.py --profile office --duration 60
  python simulator/benign.py --profile compress --repeat 3
  python simulator/benign.py --profile backup
  python simulator/benign.py --profile copy
  python simulator/benign.py --clean
"""
from __future__ import annotations

import argparse
import os
import random
import shutil
import subprocess
import sys
import time
import uuid
from pathlib import Path

try:  # works both as `python simulator/benign.py` and `import simulator.benign`
    from simulator.ransim import (PathGuardError, _is_link, generate_files, guard, load_canary_names,
                                  log_run, resolve_root)
except ImportError:  # pragma: no cover
    from ransim import PathGuardError, _is_link, generate_files, guard, load_canary_names, log_run, resolve_root

MARKER = ".benign_root"
MARKER_TEXT = "benign-lab-v1"
CORPUS = "corpus"
PROFILES = ("office", "compress", "backup", "copy")
# Same names as config.yaml agent.canary_names; used only if the config cannot be read.
DEFAULT_CANARY_NAMES = {".~budget_2026.xlsx", "000_contracts.docx"}


# --------------------------------------------------------------------------- #
# Lab
# --------------------------------------------------------------------------- #

def canary_names() -> set[str]:
    """Names of the agent's decoy files, which benign.py must never touch."""
    return load_canary_names() or set(DEFAULT_CANARY_NAMES)


def _is_canary(path: Path, keep: set[str]) -> bool:
    return path.name in keep and not path.is_dir()


def init_lab(root: Path, files: int, seed: int, keep: set[str] | None = None) -> Path:
    """Create root + marker + a corpus of dummy documents. Returns the corpus dir.

    A folder that holds only the agent's canaries counts as empty: the agent may
    have started (and placed them) before benign.py ran here for the first time.
    """
    keep = canary_names() if keep is None else set(keep)
    if root.exists():
        m = root / MARKER
        marked = m.is_file() and not _is_link(m) and m.read_text().strip() == MARKER_TEXT
        others = [c for c in root.iterdir() if not _is_canary(c, keep)]
        if not marked and others:
            raise PathGuardError(f"{root} is not empty and has no benign marker; refusing.")
    root.mkdir(parents=True, exist_ok=True)
    guard(root, MARKER).write_text(MARKER_TEXT + "\n")
    corpus = guard(root, CORPUS)
    if not corpus.exists():
        generate_files(root, files, seed, prefix=CORPUS)
        print(f"[benign] corpus created: {files} files in {corpus}")
    return corpus


def corpus_files(root: Path) -> list[Path]:
    corpus = guard(root, CORPUS)
    return sorted(guard(root, p) for p in corpus.rglob("*") if p.is_file() and not _is_link(p))


def stamp() -> str:
    return time.strftime("%Y%m%d_%H%M%S") + f"_{uuid.uuid4().hex[:4]}"


# --------------------------------------------------------------------------- #
# Profiles
# --------------------------------------------------------------------------- #

def profile_office(root: Path, rng: random.Random, duration: float, rate: float) -> int:
    """Edit documents the way Office does: temp file + replace, plus some new docs."""
    files = [p for p in corpus_files(root) if p.suffix in (".docx", ".xlsx", ".txt")]
    ops = 0
    end = time.time() + duration
    while time.time() < end:
        doc = rng.choice(files)
        data = doc.read_bytes()
        if doc.suffix == ".txt":
            data += f"\nEdited {time.ctime()} by user.\n".encode()
        else:  # keep the zip valid: re-save it with one more entry
            data = _resave_zip(data, rng)
        tmp = guard(root, doc.with_name(f"~WRL{rng.randint(1000, 9999)}.tmp"))
        tmp.write_bytes(data)
        os.replace(tmp, doc)  # the "save" rename
        ops += 1
        if rng.random() < 0.1:  # sometimes "Save As" a new document
            new = guard(root, doc.with_name(f"{doc.stem}_v{rng.randint(2, 9)}{doc.suffix}"))
            shutil.copy2(doc, new)
            files.append(new)
            ops += 1
        time.sleep(1.0 / rate)
    return ops


def _resave_zip(data: bytes, rng: random.Random) -> bytes:
    import io
    import zipfile

    src = zipfile.ZipFile(io.BytesIO(data))
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for item in src.infolist():
            if item.filename != "docProps/edit.xml":
                z.writestr(item, src.read(item.filename))
        z.writestr("docProps/edit.xml", f"<edit n='{rng.random()}' t='{time.time()}'/>")
    return out.getvalue()


def profile_compress(root: Path, repeat: int) -> int:
    """zip + tar.gz of the corpus with shutil.make_archive (7-Zip/tar stand-in)."""
    out_dir = guard(root, "archives")
    out_dir.mkdir(exist_ok=True)
    ops = 0
    for _ in range(repeat):
        for fmt in ("zip", "gztar"):
            base = guard(root, out_dir / f"corpus_{stamp()}")
            shutil.make_archive(str(base), fmt, root_dir=guard(root, CORPUS))
            ops += 1
    return ops


def profile_backup(root: Path, repeat: int) -> int:
    """Full backup copy of the corpus: robocopy (Windows) / rsync (Linux) / copytree."""
    src = guard(root, CORPUS)
    ops = 0
    for _ in range(repeat):
        dst = guard(root, Path("backup") / stamp())
        dst.parent.mkdir(exist_ok=True)
        if os.name == "nt" and shutil.which("robocopy"):
            # robocopy exit codes 0-7 mean success
            rc = subprocess.run(["robocopy", str(src), str(dst), "/E", "/NFL", "/NDL", "/NJH", "/NJS"],
                                check=False).returncode
            if rc >= 8:
                raise RuntimeError(f"robocopy failed with code {rc}")
            tool = "robocopy"
        elif shutil.which("rsync"):
            subprocess.run(["rsync", "-a", f"{src}/", f"{dst}/"], check=True)
            tool = "rsync"
        else:
            shutil.copytree(src, dst, symlinks=True)
            tool = "copytree"
        print(f"[benign] backup with {tool} -> {dst}")
        ops += 1
    return ops


def profile_copy(root: Path, rng: random.Random, count: int) -> int:
    """Photo import: write random-byte .jpeg files, copy them, rename to .jpg."""
    cam = guard(root, "camera")
    cam.mkdir(exist_ok=True)
    pics = []
    for i in range(count):
        p = guard(root, cam / f"IMG_{i:04d}.jpeg")
        if not p.exists():
            p.write_bytes(b"\xff\xd8\xff\xe0" + rng.randbytes(rng.randint(50_000, 300_000)))
        pics.append(p)
    dst_dir = guard(root, Path("photos") / stamp())
    dst_dir.mkdir(parents=True)
    ops = 0
    for p in pics:
        copied = guard(root, dst_dir / p.name)
        shutil.copy2(p, copied)
        os.replace(copied, guard(root, copied.with_suffix(".jpg")))  # extension change
        ops += 2
    # plus a plain bulk copy of the documents
    shutil.copytree(guard(root, CORPUS), guard(root, dst_dir / "docs"), symlinks=True)
    return ops + 1


def clean(root: Path, keep: set[str] | None = None) -> None:
    """Delete everything in the lab except the marker and the agent's canaries
    (deleting a canary is exactly what the agent reports as ransomware)."""
    keep = canary_names() if keep is None else set(keep)
    m = root / MARKER
    if not (m.is_file() and m.read_text().strip() == MARKER_TEXT):
        raise PathGuardError(f"{root} has no benign marker; refusing to delete it.")
    kept = 0
    for child in root.iterdir():
        if child.name == MARKER:
            continue
        if _is_canary(child, keep):
            kept += 1
            continue
        c = guard(root, child)
        if c.is_dir() and not _is_link(c):
            shutil.rmtree(c)
        else:
            c.unlink()
    print(f"[benign] cleaned {root} (kept the marker and {kept} agent canaries)")


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #

def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="RansomGuard benign activity generator")
    p.add_argument("--profile", choices=PROFILES)
    p.add_argument("--root", default="benignlab", help="lab folder (default benignlab)")
    p.add_argument("--files", type=int, default=300, help="corpus size on first run")
    p.add_argument("--duration", type=float, default=60, help="office: seconds to run")
    p.add_argument("--rate", type=float, default=5, help="office: saves per second")
    p.add_argument("--repeat", type=int, default=1, help="compress/backup: how many times")
    p.add_argument("--count", type=int, default=150, help="copy: number of photos")
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--clean", action="store_true",
                   help="delete everything in the lab except the marker and the agent's canaries")
    p.add_argument("--log", default="data/benign_runs.csv", help="ground-truth CSV log")
    a = p.parse_args(argv)
    if not a.profile and not a.clean:
        p.error("--profile or --clean is required")

    rng = random.Random(a.seed)
    try:
        root = resolve_root(a.root)
        if a.clean:
            clean(root)
            return 0
        init_lab(root, a.files, a.seed)
        start = time.time()
        if a.profile == "office":
            ops = profile_office(root, rng, a.duration, a.rate)
        elif a.profile == "compress":
            ops = profile_compress(root, a.repeat)
        elif a.profile == "backup":
            ops = profile_backup(root, a.repeat)
        else:
            ops = profile_copy(root, rng, a.count)
        end = time.time()
    except PathGuardError as e:
        print(f"[benign] REFUSED: {e}", file=sys.stderr)
        return 2
    log_run(a.log, {"run_id": uuid.uuid4().hex[:8], "mode": f"benign-{a.profile}", "start_ts": start,
                    "end_ts": end, "files": ops, "pid": os.getpid(), "root": str(root)})
    print(f"[benign] {a.profile}: {ops} operations in {end - start:.1f}s")
    return 0


if __name__ == "__main__":
    sys.exit(main())
