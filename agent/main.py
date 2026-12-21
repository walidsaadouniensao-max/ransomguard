"""Owner: B. Agent entry point (B3.2). Run as: python -m agent.main

Three things run at the same time:
  1. Window loop (every 1 s): drain file events and process I/O samples (taken
     every 0.5 s by a sampler thread), and post
     one HostFeatures per closed 10 s window to the engine (agent/features.py).
  2. Canary fast path: when an event touches a canary, the agent waits 1 s, then
     the culprit is suspended LOCALLY through A's
     response.executor.execute(), without waiting for the engine. A
     canary_hit + action_done TimelineEvent is posted so it shows on the dashboard.
  3. Poll loop (thread, every engine.poll_seconds): GET /v1/actions ->
     executor.execute(action) -> POST /v1/actions/{id}/result. After a release
     (release_isolation / release_quarantine / resume) the canaries are re-created.

Who did it (attribution):
  On Linux with auditd (sudo apt install auditd), agent/collector_attr.py gets the
  EXACT process of every write/rename/delete in the watched dirs from the kernel:
  the canary culprit is the process that touched the canary, and top_procs ranks
  processes by the files they really touched. Without auditd (Windows, or not
  root) the agent falls back to the psutil heuristic (top writer, new process,
  open files). The log says which one is used: "attribution: audit|heuristic".

The engine being down never stops the agent: features and results go to the
disk retry queue in agent/client.py.

Safety while developing:
  --dry-run  never calls the executor (every action answers ok=false "dry run").
             Use it on your own laptop. Real actions only inside the VM.
  If A's executor still raises NotImplementedError, actions answer ok=false
  "executor not implemented" and the loop keeps running.
"""
from __future__ import annotations

import argparse
import logging
import os
import signal
import threading
import time
import uuid
from collections import deque
from pathlib import Path
from queue import Queue
from typing import Callable, Optional

from agent import canary, collector_attr, collector_fs
from agent.client import EngineClient
from agent.collector_proc import ProcSampler
from agent.features import Attributed, Windower, aggregate_procs, top_from_attr
from common.schemas import Action, ActionResult, ActionType, ProcRef, TimelineEvent, TimelineKind

log = logging.getLogger("ransomguard.agent")

RELEASE_TYPES = {ActionType.release_isolation, ActionType.release_quarantine, ActionType.resume}
FAST_PATH_LOOKBACK = 5.0      # seconds of process samples kept in memory
NEW_PROCESS_SECONDS = 120.0   # a process started this long before a canary hit is "new"
CULPRIT_WAIT = 1.0            # wait this long after a canary hit, then blame the top writer
FAST_PATH_COOLDOWN = 30.0     # do not suspend the same process twice in this time
CANARY_SUPPRESS = 3.0         # ignore our own canary re-creation events for this long
SAMPLE_INTERVAL = 0.5         # process I/O sampling period (own thread)
FLUSH_GRACE = 2.0             # close a window 2 s after its end: late samples and the
                              # canary culprit decision (1 s after a hit) still get in


def load_executor() -> Callable[[Action], ActionResult]:
    from response.executor import execute
    return execute


class Agent:
    def __init__(self, cfg: dict, client: EngineClient,
                 executor: Optional[Callable[[Action], ActionResult]] = None,
                 watch_dirs: Optional[list[str]] = None, poll_dirs: Optional[list[str]] = None,
                 dry_run: bool = False, fast_path: bool = True,
                 sampler: Optional[ProcSampler] = None, attribution: str = "auto",
                 attributor=None) -> None:
        a = cfg["agent"]
        self.host_id: str = a["host_id"]
        self.poll_dirs = poll_dirs if poll_dirs is not None else list(a.get("poll_dirs", []))
        watch = watch_dirs if watch_dirs is not None else list(a["watch_dirs"])
        self.watch_dirs = [d for d in watch if d not in self.poll_dirs]  # each dir watched once
        self.canary_names: list[str] = list(a["canary_names"])
        self.poll_seconds = float(cfg["engine"].get("poll_seconds", 1))
        self.client = client
        self.executor = executor
        self.dry_run = dry_run
        self.fast_path = fast_path
        self.windower = Windower(self.host_id, canary_names=self.canary_names,
                                 skip_entropy_ext=a.get("skip_entropy_ext"),
                                 entropy_threshold=a.get("entropy_threshold", 7.5))
        self.sampler = sampler or ProcSampler(self.watch_dirs + self.poll_dirs)
        self.q: Queue = Queue()
        self.samples_q: Queue = Queue()   # (ts, list[ProcRef]) from the sampler thread
        self.recent: deque[tuple[float, list[ProcRef]]] = deque()
        self.suspended: dict[tuple[int, float], float] = {}
        self.suppress_canary_until = 0.0
        self.pending_hits: list = []
        self.pending_since = 0.0
        self.suspect: Optional[tuple[float, ProcRef]] = None  # (hit time, canary culprit)
        self.stop_event = threading.Event()
        self.observers: list = []
        self.spool_dir = os.path.normcase(str(Path(client.spool.parent).resolve()))
        self.attribution = attribution            # "auto" (auditd if possible) or "off"
        self.attributor = attributor              # collector_attr.AuditAttributor or None
        self.resolver = collector_attr.Resolver(getattr(self.sampler, "known", None))
        self.attr_q: Queue = Queue()              # list[Attributed] from the sampler thread
        self.recent_attr: deque[Attributed] = deque()
        self.culprit_source = "heuristic"

    # ---------- lifecycle ----------
    def start(self) -> None:
        placed = canary.place(self.watch_dirs + self.poll_dirs, self.canary_names)
        log.info("%d canaries in place", len(placed))
        if self.attributor is None and self.attribution == "auto":
            self.attributor = collector_attr.start(self.watch_dirs + self.poll_dirs,
                                                   exclude_pids={os.getpid()})
        log.info("attribution: %s", "audit (exact)" if self.attributor else "heuristic (psutil)")
        self.observers = collector_fs.start(self.watch_dirs, self.q, self.poll_dirs, ignore=self._ignore)
        self.sampler.sample()  # prime the write deltas
        threading.Thread(target=self._sample_loop, name="rg-sampler", daemon=True).start()
        threading.Thread(target=self._poll_loop, name="rg-poll", daemon=True).start()
        log.info("agent %s started (dry_run=%s, fast_path=%s, engine=%s)",
                 self.host_id, self.dry_run, self.fast_path, self.client.url)

    def stop(self) -> None:
        self.stop_event.set()

    def run(self) -> None:
        self.start()
        try:
            while not self.stop_event.is_set():
                self.tick(time.time())
                self.stop_event.wait(1.0)
        finally:
            collector_fs.stop(self.observers)
            if self.attributor:
                self.attributor.stop()  # removes the audit rules
            log.info("agent stopped")

    def _ignore(self, path: str) -> bool:
        p = os.path.normcase(os.path.abspath(path))
        return p == self.spool_dir or p.startswith(self.spool_dir + os.sep)

    # ---------- 1. window loop ----------
    def _sample_loop(self) -> None:
        """Samples process I/O every SAMPLE_INTERVAL s, independently of the 1 s tick,
        so short-lived processes (ransim --mode fast lives ~2 s) are not missed."""
        slow_warned = False
        while not self.stop_event.is_set():
            t = time.time()
            try:
                refs = self.sampler.sample()
                self.samples_q.put((time.time(), refs))  # stamped when the counters were read
            except Exception:
                log.exception("process sampling failed")
            if self.attributor:
                try:
                    items = [Attributed(e.ts, self.resolver.resolve(e), e.paths)
                             for e in self.attributor.poll()]
                    if items:
                        self.attr_q.put(items)
                except Exception:
                    log.exception("audit attribution failed")
            took = time.time() - t
            if took > SAMPLE_INTERVAL and not slow_warned:
                log.warning("process sampling takes %.2fs (> %.1fs): short attacks may be missed",
                            took, SAMPLE_INTERVAL)
                slow_warned = True
            self.stop_event.wait(max(0.0, SAMPLE_INTERVAL - took))

    def take_samples(self) -> list[tuple[float, list[ProcRef]]]:
        out = []
        while not self.samples_q.empty():
            out.append(self.samples_q.get_nowait())
        return out

    def take_attr(self) -> list[Attributed]:
        out: list[Attributed] = []
        while not self.attr_q.empty():
            out += self.attr_q.get_nowait()
        return out

    def tick(self, now: float, samples: Optional[list[tuple[float, list[ProcRef]]]] = None,
             attr: Optional[list[Attributed]] = None) -> list:
        """samples: (ts, refs) batches and attr: audit-attributed operations; by default
        whatever the sampler thread produced since the last tick."""
        events = collector_fs.drain(self.q)
        batches = self.take_samples() if samples is None else samples
        items = self.take_attr() if attr is None else attr
        self.windower.add_events(events)
        for ts, refs in batches:
            self.windower.add_samples(ts, refs)
            self.recent.append((ts, refs))
        self.windower.add_attr(items)
        self.recent_attr.extend(items)
        while self.recent and self.recent[0][0] < now - FAST_PATH_LOOKBACK:
            self.recent.popleft()
        while self.recent_attr and self.recent_attr[0].ts < now - FAST_PATH_LOOKBACK:
            self.recent_attr.popleft()

        hits = [e for e in events
                if canary.event_hits_canary(e, self.canary_names) and e.ts >= self.suppress_canary_until]
        if hits and not self.pending_hits:
            self.pending_since = now
        self.pending_hits += hits
        if self.pending_hits and now - self.pending_since >= CULPRIT_WAIT:
            self.on_canary(self.pending_hits, now, since=self.pending_since)
            self.pending_hits = []

        windows = [self.pin_suspect(hf) for hf in self.windower.flush(now - FLUSH_GRACE)]
        for hf in windows:
            self.client.post_host_features(hf)
            log.info("window %.0f: mod=%d ren=%d ext=%d ent=%.2f canary=%d note=%s",
                     hf.window_start, hf.files_modified, hf.files_renamed, hf.ext_changes,
                     hf.mean_write_entropy, hf.canary_hits, hf.ransom_note_seen)
        return windows

    # ---------- 2. canary fast path ----------
    def pin_suspect(self, hf):
        """Put the canary culprit first in top_procs of the window where the canary was
        hit. The engine takes top_procs[0] as the alert target, and in that first window
        the attacker has often written less than busy apps (browser, IDE) over 10 s."""
        if not self.suspect:
            return hf
        hit_ts, sus = self.suspect
        if not hf.window_start <= hit_ts < hf.window_end:
            return hf
        key = (sus.pid, sus.create_time)
        same = [p for p in hf.top_procs if (p.pid, p.create_time) == key]
        others = [p for p in hf.top_procs if (p.pid, p.create_time) != key]
        first = same[0] if same else sus
        return hf.model_copy(update={"top_procs": [first] + others[:2]})

    def culprit(self, since: float = 0.0) -> Optional[ProcRef]:
        """The process behind a canary hit.

        With auditd: the process the kernel saw touching the canary (exact), or else
        the one that touched the most watched files since the hit. Without it: the
        psutil heuristic below."""
        recent = sorted((a for a in self.recent_attr if a.ts >= since - 2.0), key=lambda a: a.ts)
        if recent:
            self.culprit_source = "audit"
            samples = [r for _, refs in self.recent for r in refs]
            for a in recent:
                if any(canary.is_canary(p, self.canary_names) for p in a.paths):
                    key = (a.proc.pid, a.proc.create_time)
                    mine = [x for x in recent if (x.proc.pid, x.proc.create_time) == key]
                    return top_from_attr(mine, samples, k=1)[0]
            return top_from_attr(recent, samples, k=1)[0]
        self.culprit_source = "heuristic"
        top = aggregate_procs((r for ts, refs in self.recent if ts >= since - 0.5 for r in refs), k=20)
        if not top:
            return None
        # Ranking: 1) has files open in the watched dirs, 2) started shortly before the
        # hit (an attack is usually a fresh process; Windows services that write in
        # bursts, like CrossDeviceService or the browser, have run for hours), 3) bytes.
        return max(top, key=lambda p: (p.files_touched > 0,
                                       p.create_time >= since - NEW_PROCESS_SECONDS,
                                       p.write_bytes))

    def on_canary(self, hits: list, now: float, since: Optional[float] = None) -> Optional[ActionResult]:
        """Called CULPRIT_WAIT seconds after the first hit: by then the attacker has
        written enough to stand out from background writers."""
        hit_ts = now - CULPRIT_WAIT if since is None else since
        target = self.culprit(hit_ts)
        if target is not None:
            self.suspect = (hit_ts, target)
        paths = sorted({e.dest_path or e.path for e in hits})
        log.warning("CANARY HIT %s, culprit (%s): %s", paths, self.culprit_source,
                    f"{target.name} pid={target.pid} {' '.join(target.cmdline)[:120]}" if target else "unknown")
        events = [TimelineEvent(ts=now, host_id=self.host_id, kind=TimelineKind.canary_hit,
                                summary=f"canary touched: {os.path.basename(paths[0])}",
                                data={"paths": paths[:10],
                                      "target": target.model_dump(mode="json") if target else None})]
        result = None
        if self.fast_path and target is not None:
            key = (target.pid, target.create_time)
            if now - self.suspended.get(key, 0.0) >= FAST_PATH_COOLDOWN:
                self.suspended[key] = now
                action = Action(action_id=f"local-{uuid.uuid4().hex[:12]}", alert_id="local-canary",
                                host_id=self.host_id, type=ActionType.suspend, target=target,
                                created_at=now)
                result = self.run_action(action)
                events.append(TimelineEvent(
                    ts=time.time(), host_id=self.host_id, kind=TimelineKind.action_done,
                    summary=f"fast path suspend {target.name} pid={target.pid}: "
                            f"{'ok' if result.ok else 'failed'}",
                    # action_type / ok: read by the dashboard's time to contain (the engine
                    # links this event to the canary's alert)
                    data={"action_type": action.type.value, "ok": result.ok, "fast_path": True,
                          "action": action.model_dump(mode="json"),
                          "result": result.model_dump(mode="json")}))
        self.client.post_timeline(events)
        return result

    # ---------- 3. engine actions ----------
    def run_action(self, action: Action) -> ActionResult:
        def fail(detail: str) -> ActionResult:
            return ActionResult(action_id=action.action_id, ok=False, detail=detail, finished_at=time.time())

        if self.dry_run:
            log.info("dry run: would %s %s", action.type.value, action.target.name if action.target else "host")
            return fail("dry run: not executed")
        try:
            execute = self.executor or load_executor()
            result = execute(action)
        except NotImplementedError:
            return fail("executor not implemented yet")
        except Exception as e:  # never let a failed action kill the agent
            log.exception("action %s failed", action.action_id)
            return fail(f"{type(e).__name__}: {e}")
        if result.action_id != action.action_id:
            result = result.model_copy(update={"action_id": action.action_id})
        return result

    def poll_once(self) -> list[ActionResult]:
        results = []
        for action in self.client.get_actions(self.host_id):
            log.warning("engine action %s %s", action.type.value, action.action_id)
            result = self.run_action(action)
            self.client.post_action_result(result)
            results.append(result)
            if action.type in RELEASE_TYPES and result.ok:
                self.recreate_canaries()
        return results

    def recreate_canaries(self) -> None:
        self.suppress_canary_until = time.time() + CANARY_SUPPRESS
        canary.place(self.watch_dirs + self.poll_dirs, self.canary_names)

    def _poll_loop(self) -> None:
        while not self.stop_event.is_set():
            try:
                self.poll_once()
            except Exception:
                log.exception("poll loop error")
            self.stop_event.wait(self.poll_seconds)


def main(argv: Optional[list[str]] = None) -> int:
    p = argparse.ArgumentParser(description="RansomGuard host agent")
    p.add_argument("--config", help="path to config.yaml (default: repo config or RG_CONFIG)")
    p.add_argument("--watch", nargs="*", help="override agent.watch_dirs")
    p.add_argument("--poll-dir", nargs="*", default=None,
                   help="folders watched by polling (SMB/CIFS mounts)")
    p.add_argument("--dry-run", action="store_true", help="never execute actions (use on your laptop)")
    p.add_argument("--no-fast-path", action="store_true", help="disable the local canary suspend")
    p.add_argument("--attribution", choices=["auto", "off"], default=None,
                   help="auto: exact attribution with auditd when available (Linux, root); "
                        "off: psutil heuristic only")
    p.add_argument("--log-level", default="INFO")
    a = p.parse_args(argv)

    logging.basicConfig(level=a.log_level.upper(), format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    from common.config import load_config

    cfg = load_config(a.config)
    client = EngineClient(cfg["engine"]["url"], cfg["engine"]["token"],
                          cfg["agent"].get("spool_dir", "data/agent_spool"))
    agent = Agent(cfg, client, watch_dirs=a.watch, poll_dirs=a.poll_dir,
                  dry_run=a.dry_run, fast_path=not a.no_fast_path,
                  attribution=a.attribution or cfg["agent"].get("attribution", "auto"))
    signal.signal(signal.SIGTERM, lambda *_: agent.stop())  # systemctl stop
    try:
        agent.run()
    except KeyboardInterrupt:
        agent.stop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
