"""eval/metrics.py: per-run metrics, the summary tables and the ablation."""
import pytest

from common.schemas import Level
from engine.fusion import fuse
from eval import metrics

T0 = 1_000_000.0


def score(t, host=0.0, net=0.0, ml=0.0):
    return {"window_start": t, "risk": 0.0, "level": "LOW", "host_rule": host, "net_rule": net, "ml": ml}


def run(kind="attack", name="a1", n=1, t0=T0, t1=T0 + 60, alerts=(), scores=(), **kw):
    return {"name": name, "kind": kind, "run": n, "t0": t0, "t1": t1, "exit_code": 0, "timed_out": False,
            "files_locked": kw.get("files_locked", 0), "files_total": kw.get("files_total", 200),
            "alerts": list(alerts), "scores": list(scores)}


def alert(ws, level="HIGH", actions=()):
    return {"alert_id": f"al-{ws}", "level": level, "risk": 0.8, "window_start": ws, "status": "open",
            "actions": list(actions)}


def action(typ, finished_at, ok=True):
    return {"type": typ, "status": "done", "ok": ok, "finished_at": finished_at}


# ---------- one run ----------

def test_attack_not_detected():
    m = metrics.attack_metrics(run(files_locked=200))
    assert m["detected"] is False and m["contained"] is False
    assert m["time_to_detect"] is None and m["time_to_contain"] is None and m["max_level"] is None
    assert m["files_lost"] == 200


def test_attack_detected_and_contained():
    alerts = [alert(T0 + 20, "CRITICAL", [action("kill", T0 + 41), action("quarantine", T0 + 42)]),
              alert(T0 + 10, "MEDIUM", [action("suspend", T0 + 23)])]
    m = metrics.attack_metrics(run(alerts=alerts, files_locked=7))
    assert m["detected"] and m["contained"]
    assert m["time_to_detect"] == 20.0        # end of the first alerted window (t0+10 .. t0+20)
    assert m["time_to_suspend"] == 23.0
    assert m["time_to_contain"] == 41.0
    assert m["max_level"] == "CRITICAL" and m["files_lost"] == 7


def test_failed_or_unfinished_kill_is_not_containment():
    alerts = [alert(T0, "HIGH", [action("kill", T0 + 5, ok=False), action("kill", None)])]
    m = metrics.attack_metrics(run(alerts=alerts))
    assert m["detected"] and not m["contained"] and m["time_to_contain"] is None


def test_benign_metrics():
    b = metrics.benign_metrics(run("benign", t1=T0 + 1800, alerts=[alert(T0, "MEDIUM"), alert(T0 + 50, "HIGH")]))
    assert b == {"any_alert": True, "high_plus": True, "n_alerts": 2, "hours": 0.5}


# ---------- tables ----------

def test_summarise_and_overall():
    runs = [
        run(n=1, alerts=[alert(T0, "HIGH", [action("kill", T0 + 30)])], files_locked=4),
        run(n=2, files_locked=200),
        run("benign", name="b1", t1=T0 + 3600, alerts=[alert(T0, "HIGH"), alert(T0 + 10, "MEDIUM")]),
    ]
    rows = metrics.summarise(runs)
    assert [r["scenario"] for r in rows] == ["a1", "b1"]
    assert rows[0]["detected"] == "1/2" and rows[0]["contained"] == "1/2" and rows[0]["ttc_s"] == 30.0
    assert rows[1]["any_alert"] == "1/1" and rows[1]["hours"] == 1.0
    o = metrics.overall(runs)
    assert o["detection_rate"] == 0.5 and o["containment_rate"] == 0.5
    assert o["false_positives_high_plus"] == 1 and o["false_positives_per_hour"] == 1.0
    assert o["median_time_to_detect_s"] == 10.0


def test_overall_without_runs():
    o = metrics.overall([])
    assert o["detection_rate"] is None and o["false_positives_per_hour"] is None


def test_to_markdown():
    md = metrics.to_markdown([{"a": 1, "b": None}, {"a": 2, "c": "x"}])
    assert md.splitlines() == ["| a | b | c |", "|---|---|---|", "| 1 |  |  |", "| 2 |  | x |"]
    assert metrics.to_markdown([]) == "(no rows)"


# ---------- ablation ----------

def test_fusion_for_keeps_the_total_weight(cfg):
    total = sum(cfg["fusion"][f"w_{p}"] for p in ("host", "net", "ml"))
    for parts in metrics.VARIANTS.values():
        f = metrics.fusion_for(cfg, parts)["fusion"]
        assert sum(f[f"w_{p}"] for p in ("host", "net", "ml")) == pytest.approx(total)
        assert all(f[f"w_{p}"] == 0.0 for p in ("host", "net", "ml") if p not in parts)
        assert f["medium"] == cfg["fusion"]["medium"] and f["high"] == cfg["fusion"]["high"]
    assert metrics.fusion_for(cfg, ("ml",))["fusion"]["w_ml"] == pytest.approx(1.0)


def test_full_variant_is_exactly_the_live_engine(cfg):
    before = dict(cfg["fusion"])
    full = metrics.fusion_for(cfg, metrics.VARIANTS["rules + ML + network"])
    assert full["fusion"] == before
    assert cfg["fusion"] == before            # the caller's config is not changed


def _rows(runs, cfg):
    return {r["variant"]: r for r in metrics.ablation(runs, cfg)}


def test_ml_only_can_detect(cfg):
    # Regression: with the live weights, ML only topped out at 0.3 < medium 0.4 and found nothing.
    rows = _rows([run(scores=[score(T0, ml=1.0)])], cfg)
    assert rows["ML only"]["detection_rate"] == 1.0
    assert rows["rules only (host)"]["detection_rate"] == 0.0


def test_rules_only_can_reach_high_without_a_canary(cfg):
    runs = [run(scores=[score(T0, host=0.6)]),
            run("benign", name="b1", t1=T0 + 3600, scores=[score(T0 + 100, host=0.8), score(T0 + 200, ml=0.9)])]
    rows = _rows(runs, cfg)
    assert rows["rules only (host)"]["detection_rate"] == 1.0
    assert rows["rules only (host)"]["benign_high_windows"] == 1        # host 0.8 -> HIGH
    assert rows["rules only (host)"]["benign_high_windows_per_hour"] == 1.0
    assert rows["ML only"]["detection_rate"] == 0.0
    assert rows["ML only"]["benign_high_windows"] == 1                  # ml 0.9 -> HIGH


def test_canary_needs_the_host_rules(cfg):
    rows = _rows([run("benign", t1=T0 + 3600, scores=[score(T0, host=0.95)])], cfg)
    assert rows["rules only (host)"]["benign_high_windows"] == 1
    assert rows["ML only"]["benign_high_windows"] == 0


def test_full_variant_matches_fuse(cfg):
    rows = [score(T0, host=0.8, net=0.6), score(T0 + 10, host=0.6, net=0.6), score(T0 + 20, host=0.3, ml=0.5),
            score(T0 + 30, ml=0.9), score(T0 + 40, host=0.7, ml=1.0)]
    levels = [fuse(s["host_rule"], s["net_rule"], s["ml"], s["host_rule"] >= 0.95, cfg)[1] for s in rows]
    high = sum(lv in (Level.HIGH, Level.CRITICAL) for lv in levels)
    assert high == 1                                     # only host 0.8 + net 0.6 (with the bonus)
    out = _rows([run("benign", t1=T0 + 3600, scores=rows)], cfg)
    assert out["rules + ML + network"]["benign_high_windows"] == high
    assert out["ML only"]["benign_high_windows"] == 2    # ml 0.9 and 1.0 on their own


def test_windows_outside_the_run_and_missing_scores_are_ignored(cfg):
    far = score(T0 + 3600, ml=1.0)                       # long after t1 + 60
    empty = {"window_start": T0, "host_rule": None, "net_rule": None, "ml": None}
    rows = _rows([run(scores=[far, empty])], cfg)
    assert all(r["detection_rate"] == 0.0 for r in rows.values())
    assert all(r["benign_high_windows_per_hour"] is None for r in rows.values())   # no benign hours
