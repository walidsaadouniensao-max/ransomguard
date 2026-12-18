"""Owner: C. The engine's brain: features in, alerts and actions out.

Flow for one (host, window):
  rules (host + network) + ML score -> fusion -> risk + level
  level >= MEDIUM -> create or update the active alert -> policy queues the next action
Every public method takes the pipeline lock, so API threads never interleave.

Network features are matched to the host through config `hosts:` (contract C4). A window
is evaluated when the host features arrive, and again when late network features arrive.
"""
import logging
import threading
from typing import Callable, Optional
from uuid import uuid4

from common.schemas import (
    Action, ActionResult, ActionType, Alert, AlertStatus, HostFeatures, Level,
    NetFeatures, TimelineEvent, TimelineKind,
)
from common.timeutil import WINDOW_SECONDS, now_utc
from engine import policy
from engine.fusion import ORDER, fuse, max_level
from engine.rules import host_rules, net_rules
from engine.store import Store

log = logging.getLogger("ransomguard.engine")
W = WINDOW_SECONDS
CONTAINING = {ActionType.suspend, ActionType.kill, ActionType.quarantine, ActionType.isolate}
RELEASE_TYPES = (ActionType.resume.value, ActionType.release_quarantine.value,
                 ActionType.release_isolation.value)
# Alerts the engine keeps working on: a confirmed alert is still an attack in progress.
ACTIVE_STATUSES = (AlertStatus.open, AlertStatus.contained, AlertStatus.confirmed)
# Timeline kinds that describe the attack itself; they are attached to the alert they lead to.
SUSPICIOUS_KINDS = (TimelineKind.canary_hit.value, TimelineKind.burst.value,
                    TimelineKind.rule_fired.value, TimelineKind.ml_anomaly.value)


class Pipeline:
    def __init__(self, store: Store, cfg: dict, scorer=None,
                 now: Callable[[], float] = now_utc) -> None:
        self.store, self.cfg, self.scorer, self.now = store, cfg, scorer, now
        self.lock = threading.RLock()
        self._ml_warned = False
        eng = cfg.get("engine", {})
        self.redeliver_after = float(eng.get("redeliver_seconds", 15))
        self.active_windows = int(eng.get("active_alert_windows", 6))
        self.calm_needed = int(cfg.get("policy", {}).get("calm_windows", 2))

    # ---------- helpers ----------
    def host_for_ip(self, ip: str) -> Optional[str]:
        for host_id, h in self.cfg.get("hosts", {}).items():
            if ip in h.get("ips", []):
                return host_id
        return None

    def _event(self, kind: TimelineKind, host_id: str, alert_id: Optional[str],
               summary: str, data: Optional[dict] = None, ts: Optional[float] = None) -> None:
        self.store.add_timeline(TimelineEvent(
            ts=self.now() if ts is None else ts, host_id=host_id, alert_id=alert_id,
            kind=kind, summary=summary, data=data or {}))

    def _ml(self, hf: HostFeatures) -> float:
        if self.scorer is None:
            return 0.0
        try:
            return max(0.0, min(1.0, float(self.scorer.score(hf))))
        except Exception as exc:  # missing model etc.: continue with rules only
            if not self._ml_warned:
                self._ml_warned = True
                log.warning("ML scorer unavailable: %s", exc)
                self._event(TimelineKind.ml_anomaly, hf.host_id, None,
                            f"WARNING: ML scorer unavailable ({exc}); using ml_score=0",
                            {"warning": True})
            return 0.0

    def _states(self, alert_id: str) -> list[policy.ActionState]:
        return [policy.ActionState(r["action"], r["status"])
                for r in self.store.list_action_rows(alert_id)]

    def _queue(self, actions: list[Action]) -> None:
        for a in actions:
            self.store.add_action(a)
            self._event(TimelineKind.action_requested, a.host_id, a.alert_id,
                        f"{a.type.value} requested", {"action_id": a.action_id, "action_type": a.type.value})

    def _advance(self, alert: Alert) -> None:
        key = policy.target_key(alert.target)
        allowed = bool(key and self.store.is_allowed(key))
        self._queue(policy.decide(alert, self._states(alert.alert_id), allowlisted=allowed, now=self.now()))

    # ---------- inputs ----------
    def on_host_features(self, hf: HostFeatures) -> None:
        with self.lock:
            self.store.put_host_features(hf)
            self.evaluate(hf.host_id, hf.window_start)

    def on_net_features(self, nf: NetFeatures) -> None:
        with self.lock:
            host_id = self.host_for_ip(nf.host_ip)
            self.store.put_net_features(nf, host_id)
            if host_id is None:
                return
            for w in (nf.window_start - W, nf.window_start, nf.window_start + W):
                self.evaluate(host_id, w)

    def on_timeline(self, ev: TimelineEvent) -> None:
        """Agent events (canary_hit, burst) come without an alert_id: attach them to the
        host's active alert when there is one, so the alert timeline shows them."""
        with self.lock:
            if ev.alert_id is None and ev.kind.value in SUSPICIOUS_KINDS:
                row = self.store.active_alert_row(ev.host_id, ev.ts - (self.active_windows + 1) * W)
                if row is not None and ev.ts >= row["first_window"] - W:
                    ev = ev.model_copy(update={"alert_id": row["alert"].alert_id})
            self.store.add_timeline(ev)

    # ---------- evaluation ----------
    def evaluate(self, host_id: str, ws: float) -> None:
        with self.lock:
            hf = self.store.get_host_features(host_id, ws)
            if hf is None:
                return
            host_score, host_reasons = host_rules(hf, self.cfg)

            net_by_window: dict[float, tuple[float, list[str]]] = {}
            for w in (ws - W, ws, ws + W):
                best: tuple[float, list[str]] = (0.0, [])
                for nf in self.store.get_net_features(host_id, w):
                    s = net_rules(nf, self.cfg)
                    if s[0] > best[0]:
                        best = s
                net_by_window[w] = best
            net_score, net_reasons = net_by_window[ws]
            net_adj = max(s for s, _ in net_by_window.values())

            ml = self._ml(hf)
            canary = hf.canary_hits >= 1
            risk, level = fuse(host_score, net_score, ml, canary, self.cfg, net_adjacent=net_adj)

            prev = self.store.get_score(host_id, ws)
            self.store.put_score(host_id, ws, risk, level.value, host_score, net_score, ml)
            changed = prev is None or risk > prev["risk"] + 1e-9

            reasons = host_reasons + [f"net: {r}" for r in net_reasons]
            if ml >= 0.5:
                reasons.append(f"ml_score {ml:.2f}")

            if changed and level != Level.LOW:
                kind = TimelineKind.canary_hit if canary else TimelineKind.rule_fired
                self._event(kind, host_id, None, "; ".join(reasons) or "suspicious window",
                            {"risk": risk, "level": level.value}, ts=ws)
                if ml >= 0.5:
                    self._event(TimelineKind.ml_anomaly, host_id, None,
                                f"anomaly score {ml:.2f}", {"ml": ml}, ts=ws)

            self._update_alert(hf, ws, risk, level, host_score, net_score, ml, reasons)

    def _update_alert(self, hf: HostFeatures, ws: float, risk: float, level: Level,
                      host_score: float, net_score: float, ml: float, reasons: list[str]) -> None:
        host_id = hf.host_id
        row = self.store.active_alert_row(host_id, ws - self.active_windows * W)

        if level == Level.LOW:
            if row is None or ws <= row["seen_window"]:
                return
            calm = row["calm_windows"] + 1
            self.store.save_alert(row["alert"], row["last_window"], ws, calm, row["created_at"])
            if row["alert"].status == AlertStatus.confirmed:
                return                      # the analyst confirmed it: never auto-resume
            act = policy.maybe_resume(row["alert"], self._states(row["alert"].alert_id),
                                      calm, self.calm_needed, self.now())
            if act:
                self._queue([act])
                self.store.set_alert_status(row["alert"].alert_id, AlertStatus.released.value)
            return

        target = hf.top_procs[0] if hf.top_procs else None
        if row is None:
            alert = Alert(alert_id=f"a-{uuid4().hex[:8]}", host_id=host_id, window_start=ws,
                          risk=risk, level=level, host_rule_score=host_score,
                          net_rule_score=net_score, ml_score=ml, reasons=reasons,
                          target=target, status=AlertStatus.open)
            self.store.save_alert(alert, ws, ws, 0, self.now())
            self._event(TimelineKind.alert_raised, host_id, alert.alert_id,
                        f"{level.value} alert, risk {risk:.2f}", {"risk": risk, "level": level.value})
        else:
            old: Alert = row["alert"]
            new_level = max_level(old.level, level)
            alert = old.model_copy(update={
                "risk": max(old.risk, risk), "level": new_level,
                "host_rule_score": max(old.host_rule_score, host_score),
                "net_rule_score": max(old.net_rule_score, net_score),
                "ml_score": max(old.ml_score, ml),
                "reasons": old.reasons + [r for r in reasons if r not in old.reasons],
                "target": old.target or target,
            })
            seen = max(row["seen_window"], ws)
            calm = 0 if ws >= row["seen_window"] else row["calm_windows"]
            self.store.save_alert(alert, max(row["last_window"], ws), seen, calm, row["created_at"])
            if ORDER[new_level] > ORDER[old.level]:
                self._event(TimelineKind.alert_raised, host_id, alert.alert_id,
                            f"escalated to {new_level.value}, risk {alert.risk:.2f}",
                            {"risk": alert.risk, "level": new_level.value})
        # rule_fired / canary_hit / ml_anomaly of this window (and agent events just before it)
        # were written before the alert existed: link them so the alert timeline is complete.
        self.store.attach_timeline(host_id, alert.alert_id, since=ws - W, kinds=SUSPICIOUS_KINDS)
        self._advance(alert)

    # ---------- agent side ----------
    def next_actions(self, host_id: str) -> list[Action]:
        with self.lock:
            return self.store.deliver_actions(host_id, self.now(), self.redeliver_after)

    def on_action_result(self, result: ActionResult) -> bool:
        with self.lock:
            row = self.store.get_action(result.action_id)
            if row is None:
                return False
            # Action acknowledgements are at-least-once. The first delivered result
            # wins; a replay is accepted without altering state or duplicating events.
            if row["status"] in ("done", "failed"):
                return True
            if not self.store.set_action_result(result):
                return False
            action: Action = row["action"]
            self._event(TimelineKind.action_done, action.host_id, action.alert_id,
                        f"{action.type.value} {'ok' if result.ok else 'FAILED'}: {result.detail}",
                        {"action_id": action.action_id, "action_type": action.type.value,
                         "ok": result.ok, "evidence_path": result.evidence_path},
                        ts=result.finished_at)
            alert = self.store.get_alert(action.alert_id)
            if alert is not None and alert.status in ACTIVE_STATUSES:
                if (result.ok and action.type in CONTAINING and alert.status == AlertStatus.open):
                    self.store.set_alert_status(alert.alert_id, AlertStatus.contained.value)
                    alert = self.store.get_alert(alert.alert_id)
                self._advance(alert)
            return True

    # ---------- analyst side ----------
    def verdict(self, alert_id: str, verdict: str) -> Optional[Alert]:
        with self.lock:
            alert = self.store.get_alert(alert_id)
            if alert is None:
                return None
            if verdict == "confirmed":
                self.store.set_alert_status(alert_id, AlertStatus.confirmed.value)
            else:
                self.store.set_alert_status(alert_id, AlertStatus.false_positive.value)
                self.store.cancel_pending(alert_id, RELEASE_TYPES)
                self._queue(policy.release_actions(alert, self._states(alert_id), self.now()))
                key = policy.target_key(alert.target)
                if key:
                    self.store.allow(key, self.now())
            self._event(TimelineKind.verdict, alert.host_id, alert_id,
                        f"analyst verdict: {verdict}", {"verdict": verdict})
            return self.store.get_alert(alert_id)

    def release_host(self, host_id: str) -> int:
        """Undo containment for a host: resume, release quarantine and isolation."""
        with self.lock:
            queued = 0
            for alert in self.store.list_alerts(host_id=host_id):
                if alert.status not in (AlertStatus.open, AlertStatus.contained, AlertStatus.confirmed):
                    continue
                self.store.cancel_pending(alert.alert_id, RELEASE_TYPES)
                acts = policy.release_actions(alert, self._states(alert.alert_id), self.now())
                self._queue(acts)
                queued += len(acts)
                self.store.set_alert_status(alert.alert_id, AlertStatus.released.value)
                self._event(TimelineKind.released, host_id, alert.alert_id,
                            "host released by the analyst", {})
            return queued

    # ---------- read side for the dashboard ----------
    def host_state(self, host_id: str) -> str:
        last_seq, isolated = -1, False
        for alert in self.store.list_alerts(host_id=host_id):
            for r in self.store.list_action_rows(alert.alert_id):
                if r["status"] == "done" and r["seq"] > last_seq:
                    if r["type"] == ActionType.isolate.value:
                        last_seq, isolated = r["seq"], True
                    elif r["type"] == ActionType.release_isolation.value:
                        last_seq, isolated = r["seq"], False
        if isolated:
            return "isolated"
        alerts = self.store.list_alerts(host_id=host_id)
        statuses = {a.status for a in alerts}
        if AlertStatus.contained in statuses:
            return "contained"
        for a in alerts:                       # confirmed: contained once a step succeeded
            if a.status == AlertStatus.confirmed and any(
                    r["status"] == "done" and r["action"].type in CONTAINING
                    for r in self.store.list_action_rows(a.alert_id)):
                return "contained"
        if statuses & {AlertStatus.open, AlertStatus.confirmed}:
            return "alert"
        return "OK"

    def hosts(self) -> list[dict]:
        out = []
        for h in self.store.list_hosts():
            out.append({"host_id": h["host_id"], "last_seen": h["last_seen"],
                        "state": self.host_state(h["host_id"]),
                        "open_alerts": len([a for a in self.store.list_alerts(host_id=h["host_id"])
                                            if a.status in ACTIVE_STATUSES])})
        return out
