"""Owner: A. SYNTHETIC HostFeatures, ONLY to test the training / scoring pipeline.

Everything made here is labelled: host_id "SYNTHETIC-host", agent_version "SYNTHETIC-..."; the
trainer refuses it without --allow-synthetic and writes "SYNTHETIC" into meta.json. The numbers
are guesses made up by the developer, NOT measurements. They prove that the code runs and the
direction is right. They say NOTHING about detection quality on real data.
"""
from __future__ import annotations

import argparse
import json
import random
from pathlib import Path
from typing import Optional

from common.schemas import HostFeatures

HOST = "SYNTHETIC-host"
VERSION = "SYNTHETIC-0"


def _mk(ws: float, **kw) -> HostFeatures:
    return HostFeatures(host_id=HOST, window_start=ws, window_end=ws + 10, agent_version=VERSION, **kw)


def benign_window(ws: float, rng: random.Random) -> HostFeatures:
    r = rng.random()
    if r < 0.60:                       # idle
        return _mk(ws)
    if r < 0.85:                       # office saves / small edits
        n = rng.randint(1, 8)
        return _mk(ws, files_modified=n, files_created=rng.randint(0, 2), distinct_dirs=rng.randint(1, 3),
                   bytes_written=n * rng.randint(5_000, 120_000), mean_write_entropy=rng.uniform(3.0, 7.9),
                   high_entropy_writes=rng.randint(0, min(n, 4)))
    if r < 0.95:                       # git clone / compile
        n = rng.randint(20, 90)
        return _mk(ws, files_created=n, files_modified=rng.randint(0, 20), distinct_dirs=rng.randint(5, 25),
                   bytes_written=n * rng.randint(2_000, 40_000), mean_write_entropy=rng.uniform(4.0, 6.5),
                   high_entropy_writes=rng.randint(0, 5))
    n = rng.randint(30, 120)           # backup / bulk copy of photos and archives (compressed, high entropy)
    return _mk(ws, files_created=n, distinct_dirs=rng.randint(1, 4), bytes_written=n * rng.randint(500_000, 4_000_000),
               mean_write_entropy=rng.uniform(7.0, 7.95), high_entropy_writes=rng.randint(8, 20))


def attack_window(ws: float, rng: random.Random) -> HostFeatures:
    n = rng.randint(100, 300)
    return _mk(ws, files_modified=n, files_renamed=n, ext_changes=n, files_created=rng.randint(0, 5),
               distinct_dirs=rng.randint(5, 40), bytes_written=n * rng.randint(20_000, 200_000),
               mean_write_entropy=rng.uniform(7.7, 7.99), high_entropy_writes=20, ransom_note_seen=rng.random() < 0.7)


def make(kind: str, n: int, seed: int = 1, start: float = 1_700_000_000.0) -> list[HostFeatures]:
    rng = random.Random(seed)
    f = benign_window if kind == "benign" else attack_window
    start = float(int(start // 10) * 10)
    return [f(start + 10 * i, rng) for i in range(n)]


def write_jsonl(rows: list[HostFeatures], path: str) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        for r in rows:
            f.write(r.model_dump_json() + "\n")
    Path(path + ".meta.json").write_text(json.dumps({"synthetic": True, "watch_dirs": ["(synthetic)"]}))


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(description="SYNTHETIC data for pipeline tests only")
    p.add_argument("--kind", choices=["benign", "attack"], default="benign")
    p.add_argument("--windows", type=int, default=3000)
    p.add_argument("--out", required=True)
    a = p.parse_args(argv)
    write_jsonl(make(a.kind, a.windows), a.out)
    print(f"wrote {a.windows} SYNTHETIC windows to {a.out}. Do not use for real training.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())