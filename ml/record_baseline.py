"""Owner: A. Record normal activity as HostFeatures JSONL, with B's agent.features (record mode).

    python -m ml.record_baseline record --hours 2 --label office    # watches config agent.watch_dirs
    python -m ml.record_baseline check data/baseline/*.jsonl

NEVER computes features itself: it calls agent.features.record(), the same code the live agent uses.
Output (not committed): data/baseline/<label>-<UTC time>.jsonl plus <file>.meta.json with the
watched folders. IMPORTANT: the model only learns what happens inside the watched folders, so the
folders used here must be the SAME as agent.watch_dirs in config.yaml when the agent runs live.
So leave --watch out (it defaults to agent.watch_dirs) and run benign.py inside one of them.
Record 6+ hours of normal use in total (office, browsing, git clone, apt upgrade, compiling, benign.py).
"""
from __future__ import annotations

import argparse
import glob
import json
import platform
import sys
import time
from pathlib import Path
from typing import Optional

from ml import transform

OUT_DIR = "data/baseline"


def record(label: str, hours: float, watch_dirs: Optional[list[str]] = None, out_dir: str = OUT_DIR,
           cfg: Optional[dict] = None, recorder=None) -> Path:
    """Record `hours` of windows. `recorder` is injectable for tests (defaults to agent.features.record)."""
    if cfg is None:
        from common.config import load_config
        cfg = load_config()
    a = cfg["agent"]
    watch = watch_dirs or list(a["watch_dirs"])
    if recorder is None:
        from agent.features import record as recorder
    stamp = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime())
    out = Path(out_dir) / f"{label}-{stamp}.jsonl"
    out.parent.mkdir(parents=True, exist_ok=True)
    started = time.time()
    n = recorder(str(out), hours * 3600.0, watch, a["host_id"], a["canary_names"],
                 a["skip_entropy_ext"], a["entropy_threshold"])
    Path(str(out) + ".meta.json").write_text(json.dumps({
        "label": label, "watch_dirs": watch, "host_id": a["host_id"], "started": started,
        "requested_hours": hours, "windows": n, "python": platform.python_version(),
        "synthetic": False, "note": "recorded with agent.features.record"}, indent=2))
    return out


def check(files: list[str]) -> dict:
    """Quality report for a set of baseline files (does not modify anything)."""
    total = kept = idle = 0
    watch_sets, issues = set(), []
    for f in files:
        rows, rep = transform.load_jsonl(f)
        total += rep["lines"]
        kept += rep["kept"]
        idle += sum(1 for r in rows if r.files_modified + r.files_created + r.files_deleted + r.files_renamed == 0)
        if rep["bad"]:
            issues.append(f"{Path(f).name}: {rep['bad']} unreadable lines")
        if rep["flagged_dropped"]:
            issues.append(f"{Path(f).name}: {rep['flagged_dropped']} windows with canary/ransom note dropped")
        side = Path(f + ".meta.json")
        if side.exists():
            watch_sets.add(tuple(json.loads(side.read_text()).get("watch_dirs", [])))
        if any(transform.is_synthetic(r) for r in rows[:1]):
            issues.append(f"{Path(f).name}: SYNTHETIC data")
    hours = kept * 10 / 3600
    if hours < 6:
        issues.append(f"only {hours:.1f} h of data (plan: 6 h or more)")
    if kept and idle / kept > 0.97:
        issues.append(f"{idle / kept:.0%} of windows are idle: record real activity too")
    if len(watch_sets) > 1:
        issues.append("files were recorded with DIFFERENT watched folders: training would mix distributions")
    return {"files": len(files), "windows": kept, "hours": round(hours, 2), "idle_fraction": round(idle / kept, 3) if kept else None,
            "watch_dirs": [list(s) for s in watch_sets], "issues": issues}


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(description="Baseline recorder (uses B's agent.features)")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("record")
    r.add_argument("--hours", type=float, required=True)
    r.add_argument("--label", default="normal")
    r.add_argument("--watch", nargs="*", help="override config agent.watch_dirs")
    r.add_argument("--out-dir", default=OUT_DIR)
    c = sub.add_parser("check")
    c.add_argument("files", nargs="+")
    a = p.parse_args(argv)
    if a.cmd == "record":
        out = record(a.label, a.hours, a.watch, a.out_dir)
        print(f"[baseline] wrote {out}")
        return 0
    files = sorted({f for pat in a.files for f in glob.glob(pat)})
    rep = check(files)
    print(json.dumps(rep, indent=2))
    return 1 if rep["issues"] else 0


if __name__ == "__main__":
    raise SystemExit(main())