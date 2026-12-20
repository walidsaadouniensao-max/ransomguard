"""Owner: A. Single entry point for the agent: execute(Action) -> ActionResult.

Dispatches by action type, always through safety.check(). B calls this from the
agent's poll loop and from the canary fast path.

Rules this file enforces:
  * execute() NEVER raises. Every failure becomes ActionResult(ok=False, detail=...).
  * Idempotent: the engine may deliver the same action twice (redelivery after 15 s).
    suspend on a suspended process is fine; kill on a dead process -> ok=False "stale target".
  * Evidence BEFORE kill: a snapshot of the live process (cwd, cmdline, parents, open files,
    connections) is taken before suspend and kill. The slower part (hashes, evidence files) is
    written AFTER the action, and a failure there never stops the action: containment first.
  * DRY-RUN (env RG_DRY_RUN=1 or config response.dry_run: true): nothing dangerous happens,
    ok=False and the detail starts with "DRY-RUN", so the engine never marks an alert contained
    when nothing was done (agreed with B and C). The ladder then stops after its first process
    step: a dry-run exercises suspend (and isolate at CRITICAL) only.
  * ISOLATION is OFF unless RG_ENABLE_ISOLATION=1 (or response.isolation_enabled: true) is set
    on that machine. It keeps the engine and the config's allow lists open, and on Linux it
    auto-releases (see response/isolate.py).
"""
from __future__ import annotations

import logging
import os
import sys
from typing import Callable, Optional

from common.schemas import Action, ActionResult, ActionType
from common.timeutil import now_utc
from response import isolate, quarantine, safety
from response.safety import ActionRefused

log = logging.getLogger("ransomguard.executor")

DRY_RUN = "DRY-RUN"


def _default_backend():
    if sys.platform.startswith("win"):
        from response import actions_windows as b
    else:
        from response import actions_linux as b
    return b


def dry_run_enabled(cfg: Optional[dict]) -> bool:
    env = os.environ.get("RG_DRY_RUN")
    if env is not None and env.strip() != "":
        return env.strip().lower() in ("1", "true", "yes")
    return bool(safety.response_cfg(cfg).get("dry_run", False))


class Executor:
    def __init__(self, cfg: Optional[dict] = None, *, dry_run: Optional[bool] = None, backend=None,
                 clock: Callable[[], float] = now_utc) -> None:
        if cfg is None:
            from common.config import load_config
            cfg = load_config()
        self.cfg = cfg
        self.dry_run = dry_run_enabled(cfg) if dry_run is None else dry_run
        self.backend = backend or _default_backend()
        self.clock = clock

    # ---------- public ----------
    def execute(self, action: Action) -> ActionResult:
        try:
            ok, detail, evidence = self._dispatch(action)
        except ActionRefused as e:
            ok, detail, evidence = False, str(e), None
        except Exception as e:  # never let an action crash the agent
            log.exception("action %s (%s) failed", action.action_id, action.type.value)
            ok, detail, evidence = False, f"{type(e).__name__}: {e}", None
        if self.dry_run:  # never report success for something that did not happen
            ok = False
            if not detail.startswith(DRY_RUN):
                detail = f"{DRY_RUN}: {detail}"
        log.warning("action %s %s -> ok=%s %s", action.action_id, action.type.value, ok, detail)
        return ActionResult(action_id=action.action_id, ok=ok, detail=detail[:500],
                            evidence_path=evidence, finished_at=self.clock())

    # ---------- dispatch ----------
    def _dispatch(self, a: Action) -> tuple[bool, str, Optional[str]]:
        t = a.type
        if t == ActionType.suspend:
            return self._process_step(a, "suspend")
        if t == ActionType.kill:
            return self._process_step(a, "kill")
        if t == ActionType.resume:
            return self._resume(a)
        if t == ActionType.quarantine:
            return self._quarantine(a)
        if t == ActionType.release_quarantine:
            return self._release_quarantine(a)
        if t == ActionType.isolate:
            return self._isolate(a)
        if t == ActionType.release_isolation:
            return self._release_isolation()
        return False, f"unknown action type {t}", None

    def _process_step(self, a: Action, verb: str) -> tuple[bool, str, Optional[str]]:
        why = safety.check(a.target, self.cfg)
        if why:
            return False, why, None
        t = a.target
        label = f"{t.name} pid={t.pid}"
        note, ev = "", None
        try:  # live data BEFORE acting (cheap: no hashing)
            snap = quarantine.snapshot_process(t, self.cfg)
        except Exception as e:  # evidence must never block containment
            log.exception("snapshot of %s failed", label)
            snap, note = None, f"; snapshot failed: {type(e).__name__}: {e}"
        if not self.dry_run:
            getattr(self.backend, verb)(t)  # raises (ActionRefused / StaleTarget) on failure
        try:  # hashes and evidence files AFTER acting, so they do not delay the suspend
            ev = str(quarantine.write_evidence(t, a.alert_id, self.cfg, snapshot=snap))
        except Exception as e:
            log.exception("evidence for %s failed", label)
            note += f"; evidence failed: {type(e).__name__}: {e}"
        done = f"would {verb}" if self.dry_run else f"{verb} done:"
        return True, f"{done} {label}{note}", ev

    def _resume(self, a: Action) -> tuple[bool, str, Optional[str]]:
        why = safety.check(a.target, self.cfg, release=True)
        if why:
            return False, why, None
        label = f"{a.target.name} pid={a.target.pid}"
        if self.dry_run:
            return True, f"would resume {label}", None
        self.backend.resume(a.target)
        return True, f"resumed {label}", None

    def _quarantine(self, a: Action) -> tuple[bool, str, Optional[str]]:
        t = a.target
        why = safety.check(t, self.cfg, require_live=False)
        if why:
            return False, why, None
        files = self._files_touched(t)
        d = quarantine.evidence_dir(a.alert_id, self.cfg)
        before = quarantine.read_notes(d)
        items_before = quarantine.active_items(d)
        ev = quarantine.quarantine(t, a.alert_id, files, cfg=self.cfg, dry_run=self.dry_run)
        new_notes = quarantine.read_notes(d)[len(before):]  # only what THIS call wrote
        moved = len(quarantine.active_items(d)) > len(items_before)
        if moved:
            detail = "evidence saved and file moved+locked"
        elif items_before and not new_notes:
            detail = "evidence saved; already quarantined"
        else:
            detail = "evidence saved"
        for n in new_notes:
            detail += "; " + n.removeprefix(f"{DRY_RUN}: ")
        return True, detail, ev

    def _release_quarantine(self, a: Action) -> tuple[bool, str, Optional[str]]:
        if self.dry_run:
            return True, "would restore quarantined files", None
        restored = quarantine.release_quarantine(a.alert_id, cfg=self.cfg)
        ev = str(quarantine.evidence_dir(a.alert_id, self.cfg))
        return True, (f"restored {len(restored)} file(s)" if restored else "nothing to restore"), ev

    def _isolate(self, a: Action) -> tuple[bool, str, Optional[str]]:
        if not isolate.isolation_enabled(self.cfg):
            return False, ("isolation disabled on this machine "
                           "(set RG_ENABLE_ISOLATION=1 in the VM's agent.env to enable it)"), None
        ip, port = isolate.engine_endpoint(self.cfg)  # refuses loopback / unresolvable
        admin, out = isolate.allow_lists(self.cfg)     # raises ValueError on a bad entry
        timer_ok = bool(getattr(self.backend, "SUPPORTS_AUTO_RELEASE", False))
        secs = isolate.auto_release_seconds(self.cfg) if timer_ok else 0
        kept = f"engine {ip}:{port}" + "".join(f", in {e}" for e in admin) + "".join(f", out {e}" for e in out)
        timer = (f"auto-release in {secs}s" if secs else "NO auto-release") if timer_ok \
            else "NO auto-release (not supported on this OS)"
        if self.dry_run:
            return True, f"would isolate except {kept}, {timer}", None
        isolate.isolate(ip, port, backend=self.backend, admin_allow=admin, allow_out=out,
                        auto_release_seconds=secs)
        return True, f"isolated except {kept}, {timer}", None

    def _release_isolation(self) -> tuple[bool, str, Optional[str]]:
        if self.dry_run:
            return True, "would release isolation", None
        removed = isolate.release_isolation(backend=self.backend)
        return True, "isolation released" if removed else "was not isolated", None

    def _files_touched(self, t) -> list[str]:
        snap = quarantine.load_snapshot(t, self.cfg) or {}
        dirs = [d for d in self.cfg.get("agent", {}).get("watch_dirs", []) if os.path.isdir(d)]
        return list(snap.get("open_files", [])) + quarantine.recent_files(dirs, since=t.create_time)


_default: Optional[Executor] = None


def execute(action: Action) -> ActionResult:
    """Module-level entry point used by agent/main.py (loads config.yaml once)."""
    global _default
    if _default is None:
        _default = Executor()
    return _default.execute(action)