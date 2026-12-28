"""Owner: A. Runs eval/scenarios.yaml and pulls alerts/actions from the API.

    # on the VICTIM VM, engine running on the server. In the lab, bash eval/eval-lab.sh does it all:
    # one file per run, lab files restored while the agent is stopped. Do NOT restore a VM snapshot
    # between runs: this script and its results live in that VM.
    python -m eval.run_eval run --engine-url http://192.168.68.1:8000 --host-id victim-ubuntu \
        --out data/eval/run1.json
    python -m eval.run_eval run --only fast,office --runs 1 --reset soft --out data/eval/quick.json
    python -m eval.run_eval report data/eval/run1.json          # tables (markdown + CSV)

Computes: detection rate, false positives per hour of benign activity, time to detect, time to
contain (until kill), files encrypted before containment, and the ablation table
(rules only / ML only / rules + ML / + network). See eval/metrics.py for the exact definitions.

Every attack run starts a fresh COPY of simulator/ransim.py from --attacker-dir (default
/tmp/rg-eval, outside the repo and the watched folders), named after the scenario: {ransim} in
scenarios.yaml. The agent quarantines the script it finds in the attacker's command line, so the
copy is moved and locked like a real malware file, and the repo's own simulator/ (protected by
response/safety.py, benign.py imports ransim) stays intact.

Limits (state them in the report): time to detect has 10 s resolution; the clock of the VM and the
server must agree (the script prints the offset); the ransim CSV is not written when the attacker
is killed, so files lost are counted from *.locked files on disk.
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import shlex
import shutil
import signal
import subprocess
import sys
import time
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Callable, Optional

import requests
import yaml

from eval import metrics

DEFAULT_SCENARIOS = Path(__file__).with_name("scenarios.yaml")
RANSIM = Path(__file__).resolve().parents[1] / "simulator" / "ransim.py"
DEFAULT_ATTACKER_DIR = "/tmp/rg-eval"


class Api:
    """Tiny client for the C10 routes we need. Replace in tests with a fake that has the same methods."""

    def __init__(self, url: str, token: str) -> None:
        self.url, self.s = url.rstrip("/"), requests.Session()
        self.s.headers["X-RG-Token"] = token

    def _get(self, path: str, **params):
        r = self.s.get(self.url + path, params=params or None, timeout=10)
        r.raise_for_status()
        return r

    def alerts(self, host_id: str) -> list[dict]:
        return self._get("/v1/alerts", host_id=host_id).json()

    def alert_actions(self, alert_id: str) -> list[dict]:
        return self._get(f"/v1/alerts/{alert_id}/actions").json()

    def scores(self, host_id: str, limit: int = 600) -> list[dict]:
        return self._get("/v1/scores", host_id=host_id, limit=limit).json()

    def release_host(self, host_id: str) -> dict:
        r = self.s.post(f"{self.url}/v1/hosts/{host_id}/release", timeout=10)
        r.raise_for_status()
        return r.json()

    def server_time(self) -> Optional[float]:
        d = self._get("/v1/alerts", limit=1).headers.get("Date")
        return parsedate_to_datetime(d).timestamp() if d else None


# ---------- running one command ----------
def run_command(cmd: str, timeout: float, cwd: Optional[str] = None) -> tuple[int, bool]:
    """Run cmd. A SIGSTOPped attacker never finishes: after `timeout` we SIGCONT and kill it."""
    proc = subprocess.Popen(shlex.split(cmd), cwd=cwd)
    try:
        return proc.wait(timeout=timeout), False
    except subprocess.TimeoutExpired:
        for sig in (signal.SIGCONT, signal.SIGKILL):
            try:
                proc.send_signal(sig)
            except OSError:
                pass
        return proc.wait(), True


def count_files(root: Optional[str]) -> tuple[Optional[int], Optional[int]]:
    """(.locked files, all user files) under root. Dot files and the ransom notes are not counted."""
    if not root or not os.path.isdir(root):
        return None, None
    locked = total = 0
    for dp, _dn, fs in os.walk(root):
        for f in fs:
            if f.startswith(".") or f.startswith("README_RESTORE"):
                continue
            total += 1
            locked += f.endswith(".locked")
    return locked, total


def collect(api, host_id: str, t0: float, t1: float, settle: float) -> tuple[list[dict], list[dict]]:
    """Alerts whose window started between t0-10 and t1+settle, with their actions; plus the score rows."""
    lo, hi = t0 - metrics.WINDOW, t1 + settle
    alerts = []
    for a in api.alerts(host_id):
        if lo <= a["window_start"] <= hi:
            acts = []
            for row in api.alert_actions(a["alert_id"]):
                res = row.get("result") or {}
                acts.append({"type": row["action"]["type"], "status": row["status"], "ok": res.get("ok"),
                             "detail": res.get("detail"), "finished_at": res.get("finished_at"),
                             "evidence_path": res.get("evidence_path")})
            alerts.append({"alert_id": a["alert_id"], "level": a["level"], "risk": a["risk"],
                           "window_start": a["window_start"], "status": a["status"], "reasons": a.get("reasons", []),
                           "actions": acts})
    scores = [s for s in api.scores(host_id) if lo <= s["window_start"] <= hi]
    return alerts, scores


def expand(template: str, **kw) -> str:
    out = template
    for k, v in kw.items():
        out = out.replace("{" + k + "}", str(v))
    return out


def attack_root_of(sc: dict, fallback: str) -> str:
    return sc.get("root") or fallback


def attacker_path(attacker_dir: str, name: str, run: int, stamp: int) -> Path:
    """A unique name per run: a restore from quarantine never collides with a newer copy."""
    return Path(attacker_dir) / f"ransim-{name}-{run}-{stamp}.py"


def prepare_attacker(dst: Path, src: Path = RANSIM) -> str:
    """Copy ransim.py to dst (outside the repo) and return the path to run."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(src, dst)
    return str(dst)


def run_all(api, spec: dict, host_id: str, *, attack_root: str, benign_root: str, only: Optional[list[str]] = None,
            runs: Optional[int] = None, reset: str = "prompt", dry_run: bool = False,
            attacker_dir: str = DEFAULT_ATTACKER_DIR,
            runner: Callable = run_command, clock: Callable[[], float] = time.time,
            sleep: Callable[[float], None] = time.sleep, ask: Callable[[str], str] = input,
            log: Callable[[str], None] = print) -> list[dict]:
    settle = float(spec.get("settle_seconds", 40))
    timeout = float(spec.get("timeout_seconds", 180))
    n = runs or int(spec.get("runs_per_scenario", 3))
    todo = [("benign", s) for s in spec.get("benign", [])] + [("attack", s) for s in spec.get("attacks", [])]
    if only:
        todo = [(k, s) for k, s in todo if s["name"] in only]
    results = []
    for kind, sc in todo:
        root = expand(attack_root_of(sc, attack_root), repo=os.getcwd())
        base = expand(sc["cmd"], attack_root=attack_root, benign_root=benign_root, repo=os.getcwd(), root=root)
        for i in range(1, n + 1):
            if reset == "prompt":
                ask(f"[{sc['name']} run {i}/{n}] Restore the VM snapshot now, then press Enter ")
            cmd = base
            if "{ransim}" in base:  # after the prompt: a snapshot restore would remove the copy
                dst = attacker_path(attacker_dir, sc["name"], i, int(clock()))
                cmd = expand(base, ransim=dst if dry_run else prepare_attacker(dst))
            log(f"[eval] {kind} {sc['name']} run {i}/{n}: {cmd}")
            if dry_run:
                continue
            t0 = clock()
            code, timed_out = runner(cmd, timeout)
            t1 = clock()
            sleep(settle)
            locked, total = count_files(root) if kind == "attack" else (None, None)
            alerts, scores = collect(api, host_id, t0, t1, settle)
            results.append({"name": sc["name"], "kind": kind, "run": i, "t0": t0, "t1": t1, "cmd": cmd,
                            "exit_code": code, "timed_out": timed_out, "files_locked": locked,
                            "files_total": total, "alerts": alerts, "scores": scores})
            if reset == "soft":
                soft_reset(api, host_id, spec, root, kind, runner, sleep, settle, log)
    return results


def soft_reset(api, host_id, spec, root, kind, runner, sleep, settle, log) -> None:
    """Release what the engine did (quarantine, isolation), then decrypt the lab. Not a replacement
    for the snapshot when you want a perfectly clean machine."""
    try:
        api.release_host(host_id)
        sleep(min(settle, 15))  # the agent polls every 1 s; release actions are delivered one step at a time
    except Exception as e:
        log(f"[eval] release failed: {e}")
    if kind == "attack" and spec.get("cleanup_attack"):
        runner(expand(spec["cleanup_attack"], root=root), 120)


def clock_offset(api, local: Callable[[], float] = time.time) -> Optional[float]:
    try:
        st = api.server_time()
    except Exception:
        return None
    return None if st is None else local() - st


def report(runs: list[dict], cfg: dict) -> str:
    parts = ["## Per scenario", metrics.to_markdown(metrics.summarise(runs)),
             "\n## Overall", metrics.to_markdown([metrics.overall(runs)]),
             "\n## Ablation (recomputed from stored scores with engine.fusion.fuse)",
             metrics.to_markdown(metrics.ablation(runs, cfg))]
    return "\n".join(parts)


def write_csv(runs: list[dict], path: Path) -> None:
    rows = []
    for r in runs:
        m = metrics.attack_metrics(r) if r["kind"] == "attack" else metrics.benign_metrics(r)
        rows.append({"name": r["name"], "kind": r["kind"], "run": r["run"], **m})
    cols = list(dict.fromkeys(k for r in rows for k in r))
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=cols)
        w.writeheader()
        w.writerows(rows)


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(description="RansomGuard evaluation runner")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--scenarios", default=str(DEFAULT_SCENARIOS))
    r.add_argument("--engine-url")
    r.add_argument("--token", help="analyst token (default: RG_ANALYST_TOKEN, else RG_TOKEN)")
    r.add_argument("--host-id")
    r.add_argument("--attack-root", default="/home/victim/testlab")
    r.add_argument("--benign-root", default="/home/victim/benignlab")
    r.add_argument("--attacker-dir", default=DEFAULT_ATTACKER_DIR,
                   help="where each attack run gets its fresh copy of ransim.py (outside the repo)")
    r.add_argument("--only", help="comma separated scenario names")
    r.add_argument("--runs", type=int)
    r.add_argument("--reset", choices=["prompt", "soft", "none"], default="prompt")
    r.add_argument("--dry-run", action="store_true", help="print the plan, run nothing")
    r.add_argument("--out", default="data/eval/results.json")
    q = sub.add_parser("report")
    q.add_argument("results")
    a = p.parse_args(argv)

    from common.config import analyst_token, load_config
    cfg = load_config()
    if a.cmd == "report":
        runs = json.loads(Path(a.results).read_text())["runs"]
        print(report(runs, cfg))
        write_csv(runs, Path(a.results).with_suffix(".csv"))
        return 0

    spec = yaml.safe_load(Path(a.scenarios).read_text())
    api = Api(a.engine_url or cfg["engine"]["url"], a.token or analyst_token(cfg))  # reads + release
    host_id = a.host_id or cfg["agent"]["host_id"]
    off = clock_offset(api)
    if off is None:
        print("[eval] WARNING: could not read the server clock")
    elif abs(off) > 2:
        print(f"[eval] WARNING: this machine's clock differs from the engine by {off:+.1f} s. "
              "Fix it (chrony / VirtualBox guest additions) or the times are wrong.")
    runs = run_all(api, spec, host_id, attack_root=a.attack_root, benign_root=a.benign_root,
                   only=a.only.split(",") if a.only else None, runs=a.runs, reset=a.reset, dry_run=a.dry_run,
                   attacker_dir=a.attacker_dir)
    if not a.dry_run:
        out = Path(a.out)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps({"host_id": host_id, "clock_offset_s": off, "runs": runs}, indent=2))
        print(report(runs, cfg))
        write_csv(runs, out.with_suffix(".csv"))
    return 0


if __name__ == "__main__":
    sys.exit(main())