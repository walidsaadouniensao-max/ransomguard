"""Owner: B. HTTP client for the engine API (contract C10, B3.1).

  EngineClient(url, token)
    .post_host_features(hf)      POST /v1/host-features
    .post_timeline(events)       POST /v1/timeline
    .get_actions(host_id)        GET  /v1/actions?host_id=   -> list[Action] ([] if the engine is down)
    .post_action_result(result)  POST /v1/actions/{id}/result

Every call carries the X-RG-Token header.

Retry queue on disk: if the engine cannot be reached (connection error, timeout
or 5xx), the request is appended to <spool_dir>/spool.jsonl and resent, oldest
first, before the next request. So no window is lost while the engine restarts,
and the engine still receives them in order. 4xx answers (bad token, invalid
payload, unknown action) are NOT queued: retrying them would never succeed.
The queue keeps at most `max_spool` requests (oldest dropped first).

The module-level functions keep the day-1 signatures and use a client built
from config.yaml (engine.url, engine.token / RG_TOKEN).
"""
from __future__ import annotations

import json
import logging
import threading
from pathlib import Path
from typing import Any, Optional

import requests

from common.schemas import Action, ActionResult, HostFeatures, TimelineEvent

log = logging.getLogger("ransomguard.agent.client")


class EngineUnavailable(Exception):
    """Connection error, timeout or 5xx: worth retrying later."""


class EngineClient:
    def __init__(self, url: str, token: str, spool_dir: str = "data/agent_spool",
                 timeout: Optional[float] = 3.0, max_spool: int = 10_000, http: Any = None) -> None:
        self.url = url.rstrip("/")
        self.headers = {"X-RG-Token": token}
        self.timeout = timeout
        self.max_spool = max_spool
        self.http = http or requests.Session()  # anything with .get/.post like requests
        self.spool = Path(spool_dir) / "spool.jsonl"
        self.lock = threading.Lock()            # main loop and poll loop share the client

    # ---------- low level ----------
    def _request(self, method: str, path: str, body: Any = None, params: Optional[dict] = None):
        kw = {"headers": self.headers}
        if self.timeout is not None:  # None: no timeout (FastAPI TestClient in tests)
            kw["timeout"] = self.timeout
        try:
            if method == "GET":
                r = self.http.get(self.url + path, params=params, **kw)
            else:
                r = self.http.post(self.url + path, json=body, **kw)
        except Exception as e:  # requests.ConnectionError, Timeout, httpx errors in tests...
            raise EngineUnavailable(str(e)) from e
        if r.status_code >= 500:
            raise EngineUnavailable(f"{path}: HTTP {r.status_code}")
        return r

    def _send(self, path: str, body: Any) -> bool:
        """POST now if possible, otherwise queue it. Returns True if delivered now."""
        with self.lock:
            self._flush_locked()
            if self.spool_size() == 0:
                try:
                    r = self._request("POST", path, body)
                except EngineUnavailable as e:
                    log.warning("engine unavailable (%s), queued %s", e, path)
                else:
                    if r.status_code >= 400:
                        log.error("engine refused %s: HTTP %s %s", path, r.status_code, r.text[:200])
                    return True
            self._append(path, body)
            return False

    # ---------- disk queue ----------
    def _read_spool(self) -> list[dict]:
        if not self.spool.exists():
            return []
        out = []
        for line in self.spool.read_text(encoding="utf-8").splitlines():
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue  # half-written line after a crash
        return out

    def _write_spool(self, items: list[dict]) -> None:
        self.spool.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.spool.with_suffix(".tmp")
        tmp.write_text("".join(json.dumps(i) + "\n" for i in items), encoding="utf-8")
        tmp.replace(self.spool)

    def _append(self, path: str, body: Any) -> None:
        items = self._read_spool() + [{"path": path, "body": body}]
        if len(items) > self.max_spool:
            log.warning("spool full, dropping %d oldest requests", len(items) - self.max_spool)
            items = items[-self.max_spool:]
        self._write_spool(items)

    def spool_size(self) -> int:
        return len(self._read_spool())

    def _flush_locked(self) -> int:
        items = self._read_spool()
        if not items:
            return 0
        sent = 0
        for item in items:
            try:
                r = self._request("POST", item["path"], item["body"])
            except EngineUnavailable:
                break
            if r.status_code >= 400:
                log.error("dropping queued %s: HTTP %s", item["path"], r.status_code)
            sent += 1
        self._write_spool(items[sent:])
        if sent:
            log.info("resent %d queued requests, %d left", sent, len(items) - sent)
        return sent

    def flush(self) -> int:
        """Resend queued requests (oldest first). Returns how many left the queue."""
        with self.lock:
            return self._flush_locked()

    # ---------- C10 routes ----------
    def post_host_features(self, hf: HostFeatures) -> bool:
        return self._send("/v1/host-features", hf.model_dump(mode="json"))

    def post_timeline(self, events: list[TimelineEvent]) -> bool:
        if not events:
            return True
        return self._send("/v1/timeline", [e.model_dump(mode="json") for e in events])

    def post_action_result(self, result: ActionResult) -> bool:
        return self._send(f"/v1/actions/{result.action_id}/result", result.model_dump(mode="json"))

    def get_actions(self, host_id: str) -> list[Action]:
        """Pending actions for this host; [] if the engine is down (not queued)."""
        try:
            with self.lock:
                r = self._request("GET", "/v1/actions", params={"host_id": host_id})
        except EngineUnavailable as e:
            log.debug("poll failed: %s", e)
            return []
        if r.status_code != 200:
            log.error("GET /v1/actions: HTTP %s %s", r.status_code, r.text[:200])
            return []
        return [Action.model_validate(a) for a in r.json()]


# ---------- day-1 module-level API ----------
_default: Optional[EngineClient] = None


def default_client() -> EngineClient:
    global _default
    if _default is None:
        from common.config import load_config

        cfg = load_config()
        _default = EngineClient(cfg["engine"]["url"], cfg["engine"]["token"],
                                cfg.get("agent", {}).get("spool_dir", "data/agent_spool"))
    return _default


def post_host_features(hf: HostFeatures) -> None:
    default_client().post_host_features(hf)


def post_timeline(events: list[TimelineEvent]) -> None:
    default_client().post_timeline(events)


def get_actions(host_id: str) -> list[Action]:
    return default_client().get_actions(host_id)


def post_action_result(result: ActionResult) -> None:
    default_client().post_action_result(result)
