"""Owner: C. The real engine API (contract C10 plus a few read routes for the dashboard).

Run:  uvicorn engine.api:app --port 8000
Every call needs the header X-RG-Token. Two tokens:
  agent token   (engine.token, env RG_TOKEN): what the agent and the sensor send. It only allows
                posting features, timeline events and action results, and polling actions.
  analyst token (engine.analyst_token, env RG_ANALYST_TOKEN): dashboard and eval. It allows
                everything, including verdicts, release and the allowlist. When it is not set,
                the agent token is also the analyst token (one token for everything, as before).
The token on the victim machine should be the agent token only: a process that steals it
cannot mark its own alert as a false positive or release containment.
engine/stub_api.py is the old day-1 stub that always answers with example data.

Extra routes (additive, used by the dashboard):
  GET /v1/hosts                   state of each host (OK / contained / isolated), last window
  GET /v1/scores?host_id=&limit=  risk per window, for the risk-over-time chart
  GET /v1/alerts/{id}/actions     actions and their status/results (evidence paths)
  GET /v1/status                  engine time and ML state (on / stub / off / error)
  GET /v1/allowlist               targets allowlisted by false-positive verdicts
  DELETE /v1/allowlist?key=       remove one
"""
import hmac
import ipaddress
import logging
import math
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query

from common.config import analyst_token, load_config
from common.schemas import (
    Action, ActionResult, Alert, HostFeatures, NetFeatures, TimelineEvent, Verdict,
)
from engine.pipeline import Pipeline
from engine.store import Store
from common.timeutil import WINDOW_SECONDS, now_utc, window_start

log = logging.getLogger("ransomguard.engine")
DEFAULT_TOKEN = "change-me"


def _validate_window(obj, counters: tuple[str, ...], label: str) -> None:
    start, end = obj.window_start, obj.window_end
    if not math.isfinite(start) or not math.isfinite(end):
        raise HTTPException(status_code=422, detail=f"{label} window timestamps must be finite")
    if start < 0 or end < 0 or start != window_start(start) or end != start + WINDOW_SECONDS:
        raise HTTPException(status_code=422, detail=f"{label} window must be aligned to {WINDOW_SECONDS}-second UTC windows")
    if any(getattr(obj, name) < 0 for name in counters):
        raise HTTPException(status_code=422, detail=f"{label} counters must be non-negative")


def _default_scorer(cfg: dict):
    try:
        from ml.scorer import Scorer
        return Scorer(cfg.get("ml", {}).get("model_dir", "ml/model"))
    except Exception as exc:  # missing dependency or model: rules only
        log.warning("ML scorer not loaded (%s: %s): the engine runs on rules only",
                    type(exc).__name__, exc)
        return None


def _tokens(cfg: dict) -> tuple[str, str]:
    agent, analyst = cfg["engine"].get("token") or "", analyst_token(cfg) or ""
    if not agent.strip() or not analyst.strip():
        raise ValueError("engine.token (RG_TOKEN) must not be empty: an empty token turns authentication off")
    if DEFAULT_TOKEN in (agent, analyst):
        log.warning("the engine uses the default token %r from config.yaml: set RG_TOKEN", DEFAULT_TOKEN)
    if agent == analyst:
        log.info("one token for the agent and the analyst; set RG_ANALYST_TOKEN to separate them")
    return agent, analyst


def create_app(cfg: Optional[dict] = None, db_path: Optional[str] = None, scorer=None) -> FastAPI:
    cfg = cfg or load_config()
    agent_tok, analyst_tok = _tokens(cfg)
    store = Store(db_path or cfg["engine"].get("db_path", "engine/ransomguard.db"))
    pipe = Pipeline(store, cfg, scorer if scorer is not None else _default_scorer(cfg))
    if pipe.ml_status() != "on":
        log.warning("ML is %s: ml_score = 0, so without a canary hit or network evidence "
                    "no alert goes above MEDIUM", pipe.ml_status())
    app = FastAPI(title="RansomGuard engine")
    app.state.pipeline = pipe

    def _matches(given: str, allowed: tuple[str, ...]) -> bool:
        ok = False
        for t in allowed:                     # compare with every token: constant time
            ok |= hmac.compare_digest(given.encode(), t.encode())
        return ok

    async def check_agent(x_rg_token: str = Header(default="")) -> None:
        if not _matches(x_rg_token, (agent_tok, analyst_tok)):
            raise HTTPException(status_code=401, detail="bad or missing X-RG-Token")

    async def check_analyst(x_rg_token: str = Header(default="")) -> None:
        if not _matches(x_rg_token, (analyst_tok,)):
            raise HTTPException(status_code=401, detail="bad or missing X-RG-Token (analyst token needed)")

    auth = [Depends(check_agent)]             # agent and sensor routes
    analyst = [Depends(check_analyst)]        # verdicts, release, allowlist and dashboard reads

    @app.post("/v1/host-features", dependencies=auth)
    async def post_host_features(hf: HostFeatures) -> dict:
        if not hf.host_id.strip():
            raise HTTPException(status_code=422, detail="host_id must not be empty")
        _validate_window(hf, ("files_modified", "files_created", "files_deleted", "files_renamed",
                              "ext_changes", "distinct_dirs", "bytes_written", "high_entropy_writes",
                              "canary_hits"), "host")
        if not math.isfinite(hf.mean_write_entropy) or not 0 <= hf.mean_write_entropy <= 8:
            raise HTTPException(status_code=422, detail="mean_write_entropy must be between 0 and 8")
        if any(p.pid <= 0 or p.write_bytes < 0 or p.files_touched < 0
               or not math.isfinite(p.create_time) for p in hf.top_procs):
            raise HTTPException(status_code=422, detail="top_procs contains an invalid process reference")
        pipe.on_host_features(hf)
        return {"ok": True}

    @app.post("/v1/net-features", dependencies=auth)
    async def post_net_features(nf: NetFeatures) -> dict:
        try:
            ipaddress.ip_address(nf.host_ip)
        except ValueError:
            raise HTTPException(status_code=422, detail="host_ip must be an IPv4 or IPv6 address") from None
        _validate_window(nf, ("smb_write_ops", "smb_rename_ops", "smb_delete_ops", "smb_distinct_files",
                              "smb_bytes", "dns_queries", "new_dst_ips"), "network")
        if not math.isfinite(nf.dns_nxdomain_ratio) or not 0 <= nf.dns_nxdomain_ratio <= 1:
            raise HTTPException(status_code=422, detail="dns_nxdomain_ratio must be between 0 and 1")
        pipe.on_net_features(nf)
        return {"ok": True}

    @app.post("/v1/timeline", dependencies=auth)
    async def post_timeline(events: list[TimelineEvent]) -> dict:
        if any(not ev.host_id.strip() or not math.isfinite(ev.ts) for ev in events):
            # all or nothing: nothing is stored when one event is invalid
            raise HTTPException(status_code=422, detail="timeline events require a host_id and finite timestamp")
        for ev in events:
            pipe.on_timeline(ev)
        return {"ok": True, "count": len(events)}

    @app.get("/v1/actions", dependencies=auth, response_model=list[Action])
    async def get_actions(host_id: str) -> list[Action]:
        return pipe.next_actions(host_id)

    @app.post("/v1/actions/{action_id}/result", dependencies=auth)
    async def post_action_result(action_id: str, result: ActionResult) -> dict:
        if result.action_id != action_id:
            raise HTTPException(status_code=422, detail="action_id mismatch")
        if result.finished_at < 0 or not math.isfinite(result.finished_at):
            raise HTTPException(status_code=422, detail="finished_at must be a finite UTC epoch")
        if not pipe.on_action_result(result):
            raise HTTPException(status_code=404, detail="unknown action")
        return {"ok": True}

    @app.get("/v1/alerts", dependencies=analyst, response_model=list[Alert])
    async def get_alerts(status: Optional[str] = None, host_id: Optional[str] = None) -> list[Alert]:
        return store.list_alerts(status=status, host_id=host_id)

    @app.get("/v1/alerts/{alert_id}/timeline", dependencies=analyst, response_model=list[TimelineEvent])
    async def get_alert_timeline(alert_id: str) -> list[TimelineEvent]:
        if store.get_alert(alert_id) is None:
            raise HTTPException(status_code=404, detail="unknown alert")
        return store.list_timeline(alert_id)

    @app.post("/v1/alerts/{alert_id}/verdict", dependencies=analyst)
    async def post_verdict(alert_id: str, v: Verdict) -> dict:
        alert = pipe.verdict(alert_id, v.verdict)
        if alert is None:
            raise HTTPException(status_code=404, detail="unknown alert")
        return {"ok": True, "alert_id": alert_id, "verdict": v.verdict, "status": alert.status.value}

    @app.post("/v1/hosts/{host_id}/release", dependencies=analyst)
    async def release_host(host_id: str) -> dict:
        return {"ok": True, "host_id": host_id, "actions_queued": pipe.release_host(host_id)}

    # ---- extra read routes for the dashboard ----
    @app.get("/v1/hosts", dependencies=analyst)
    async def get_hosts() -> list[dict]:
        return pipe.hosts()

    @app.get("/v1/scores", dependencies=analyst)
    async def get_scores(host_id: Optional[str] = None, limit: int = 300) -> list[dict]:
        return store.list_scores(host_id, limit)

    @app.get("/v1/alerts/{alert_id}/actions", dependencies=analyst)
    async def get_alert_actions(alert_id: str) -> list[dict]:
        out = []
        for r in store.list_action_rows(alert_id):
            res = ActionResult.model_validate_json(r["result"]) if r["result"] else None
            out.append({"action": r["action"].model_dump(mode="json"), "status": r["status"],
                        "result": res.model_dump(mode="json") if res else None})
        return out

    @app.get("/v1/status", dependencies=analyst)
    async def get_status() -> dict:
        return {"ok": True, "server_time": now_utc(), "ml": pipe.ml_status(),
                "separate_analyst_token": agent_tok != analyst_tok}

    @app.get("/v1/allowlist", dependencies=analyst)
    async def get_allowlist() -> list[dict]:
        return store.list_allowlist()

    @app.delete("/v1/allowlist", dependencies=analyst)
    async def delete_allowlist(key: str = Query(..., min_length=1)) -> dict:
        if not store.disallow(key):
            raise HTTPException(status_code=404, detail="not in the allowlist")
        return {"ok": True, "key": key}

    return app


app = create_app()
