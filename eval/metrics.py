"""Owner: A. Pure functions for the evaluation: no network, no files, easy to test.

Run record (made by eval/run_eval.py), one per scenario run:
  {name, kind: "attack"|"benign", run, t0, t1, exit_code, timed_out, files_locked, files_total,
   alerts: [{alert_id, level, risk, window_start, status, actions: [{type, status, ok, finished_at}]}],
   scores: [{window_start, risk, level, host_rule, net_rule, ml}]}
All times are UTC epoch seconds on the victim clock (agent clock), except nothing else is mixed in.
"""
from __future__ import annotations

import statistics
from typing import Iterable, Optional

from common.schemas import Level
from engine.fusion import ORDER, fuse

WINDOW = 10.0
HIGH_PLUS = (Level.HIGH.value, Level.CRITICAL.value)


def _alerts_in_run(run: dict) -> list[dict]:
    return sorted(run.get("alerts", []), key=lambda a: a["window_start"])


def _action(alert: dict, typ: str) -> Optional[dict]:
    for a in alert.get("actions", []):
        if a["type"] == typ and a.get("ok") and a.get("finished_at") is not None:
            return a
    return None


def attack_metrics(run: dict) -> dict:
    """Detection and containment of ONE attack run.
    time_to_detect: end of the first alerted window minus t0 (resolution 10 s, because windows are 10 s).
    time_to_contain: finished_at of the first successful `kill` minus t0 (the plan: until kill).
    files_lost: *.locked files found after the run (the attacker is dead after kill, so this is what was lost)."""
    alerts = _alerts_in_run(run)
    t0 = run["t0"]
    out = {"detected": bool(alerts), "contained": False, "time_to_detect": None, "time_to_suspend": None,
           "time_to_contain": None, "files_lost": run.get("files_locked"), "files_total": run.get("files_total"),
           "max_level": None}
    if not alerts:
        return out
    out["time_to_detect"] = max(0.0, alerts[0]["window_start"] + WINDOW - t0)
    out["max_level"] = max((a["level"] for a in alerts), key=lambda lv: ORDER[Level(lv)])
    kills = [a for al in alerts if (a := _action(al, "kill"))]
    susp = [a for al in alerts if (a := _action(al, "suspend"))]
    if kills:
        out["contained"] = True
        out["time_to_contain"] = max(0.0, min(k["finished_at"] for k in kills) - t0)
    if susp:
        out["time_to_suspend"] = max(0.0, min(s["finished_at"] for s in susp) - t0)
    return out


def benign_metrics(run: dict) -> dict:
    alerts = _alerts_in_run(run)
    return {"any_alert": bool(alerts), "high_plus": any(a["level"] in HIGH_PLUS for a in alerts),
            "n_alerts": len(alerts), "hours": max(0.0, run["t1"] - run["t0"]) / 3600.0}


def _med(xs: Iterable[Optional[float]]) -> Optional[float]:
    v = [x for x in xs if x is not None]
    return round(statistics.median(v), 1) if v else None


def summarise(runs: list[dict]) -> list[dict]:
    """One row per scenario name."""
    names = list(dict.fromkeys(r["name"] for r in runs))
    rows = []
    for n in names:
        rs = [r for r in runs if r["name"] == n]
        if rs[0]["kind"] == "attack":
            ms = [attack_metrics(r) for r in rs]
            rows.append({"scenario": n, "kind": "attack", "runs": len(rs),
                         "detected": f"{sum(m['detected'] for m in ms)}/{len(rs)}",
                         "contained": f"{sum(m['contained'] for m in ms)}/{len(rs)}",
                         "ttd_s": _med(m["time_to_detect"] for m in ms),
                         "ttc_s": _med(m["time_to_contain"] for m in ms),
                         "files_lost": _med(m["files_lost"] for m in ms),
                         "files_total": _med(m["files_total"] for m in ms)})
        else:
            ms = [benign_metrics(r) for r in rs]
            rows.append({"scenario": n, "kind": "benign", "runs": len(rs),
                         "any_alert": f"{sum(m['any_alert'] for m in ms)}/{len(rs)}",
                         "high_plus": f"{sum(m['high_plus'] for m in ms)}/{len(rs)}",
                         "hours": round(sum(m["hours"] for m in ms), 3)})
    return rows


def overall(runs: list[dict]) -> dict:
    att = [attack_metrics(r) for r in runs if r["kind"] == "attack"]
    ben = [benign_metrics(r) for r in runs if r["kind"] == "benign"]
    hours = sum(b["hours"] for b in ben)
    fp = sum(sum(1 for a in r.get("alerts", []) if a["level"] in HIGH_PLUS) for r in runs if r["kind"] == "benign")
    return {"attack_runs": len(att),
            "detection_rate": round(sum(a["detected"] for a in att) / len(att), 3) if att else None,
            "containment_rate": round(sum(a["contained"] for a in att) / len(att), 3) if att else None,
            "benign_runs": len(ben), "benign_hours": round(hours, 3),
            "false_positives_high_plus": fp,
            "false_positives_per_hour": round(fp / hours, 2) if hours > 0 else None,
            "median_time_to_detect_s": _med(a["time_to_detect"] for a in att),
            "median_time_to_contain_s": _med(a["time_to_contain"] for a in att)}


# ---------- ablation: recompute the risk of every stored window with parts switched off ----------
# variant -> the components that stay on. Their fusion weights are rescaled to the full total
# (fusion_for): with the live weights a variant could never reach the thresholds, e.g. "ML only"
# topped out at w_ml = 0.3 < medium = 0.4 and stayed LOW even with an ML score of 1.0 everywhere.
VARIANTS: dict[str, tuple[str, ...]] = {
    "rules only (host)": ("host",),
    "ML only": ("ml",),
    "rules + ML": ("host", "ml"),
    "rules + ML + network": ("host", "net", "ml"),  # all on: exactly the live engine's weights
}


def fusion_for(cfg: dict, parts: tuple[str, ...]) -> dict:
    """A copy of cfg whose fusion keeps only `parts`, their weights rescaled to the same total."""
    f = dict(cfg["fusion"])
    w = {p: float(f[f"w_{p}"]) for p in ("host", "net", "ml")}
    kept = sum(w[p] for p in parts)
    scale = sum(w.values()) / kept if kept > 0 else 0.0  # exactly 1.0 when every part is on
    for p in w:
        f[f"w_{p}"] = w[p] * scale if p in parts else 0.0
    return {**cfg, "fusion": f}


def ablation(runs: list[dict], cfg: dict) -> list[dict]:
    """Detection rate on attack runs, and benign windows flagged HIGH+ per hour, per variant.
    Uses engine.fusion.fuse with the config thresholds, the stored component scores and the
    rescaled weights. Approximations: the canary rule is detected as host_rule >= 0.95 (the score
    stored for a canary hit), and the network bonus uses the same window only (the engine also
    looks at the two neighbouring windows)."""
    rows = []
    for vname, parts in VARIANTS.items():
        vcfg = fusion_for(cfg, parts)
        det = n_att = fp_windows = 0
        hours = 0.0
        for r in runs:
            levels = []
            for s in r.get("scores", []):
                if not (r["t0"] - WINDOW <= s["window_start"] <= r["t1"] + 60):
                    continue
                host = float(s.get("host_rule") or 0.0) if "host" in parts else 0.0
                net = float(s.get("net_rule") or 0.0) if "net" in parts else 0.0
                ml = float(s.get("ml") or 0.0) if "ml" in parts else 0.0
                levels.append(fuse(host, net, ml, "host" in parts and host >= 0.95, vcfg)[1])
            if r["kind"] == "attack":
                n_att += 1
                det += any(ORDER[lv] >= ORDER[Level.MEDIUM] for lv in levels)
            else:
                hours += (r["t1"] - r["t0"]) / 3600.0
                fp_windows += sum(ORDER[lv] >= ORDER[Level.HIGH] for lv in levels)
        rows.append({"variant": vname, "detection_rate": round(det / n_att, 3) if n_att else None,
                     "benign_high_windows": fp_windows,
                     "benign_high_windows_per_hour": round(fp_windows / hours, 2) if hours > 0 else None})
    return rows


def to_markdown(rows: list[dict]) -> str:
    if not rows:
        return "(no rows)"
    cols = list(dict.fromkeys(k for r in rows for k in r))
    head = "| " + " | ".join(cols) + " |\n|" + "|".join("---" for _ in cols) + "|\n"
    return head + "\n".join("| " + " | ".join("" if r.get(c) is None else str(r.get(c)) for c in cols) + " |" for r in rows)