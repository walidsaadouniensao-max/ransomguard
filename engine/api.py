"""Owner: C. The real engine API (contract C10 plus a few read routes for the dashboard).

Run:  uvicorn engine.api:app --port 8000
Every call needs the header X-RG-Token (config engine.token or the RG_TOKEN env variable).
engine/stub_api.py is the old day-1 stub that always answers with example data.

Extra routes (additive, used by the dashboard):
  GET /v1/hosts                   state of each host (OK / contained / isolated)
  GET /v1/scores?host_id=&limit=  risk per window, for the risk-over-time chart
  GET /v1/alerts/{id}/actions     actions and their status/results (evidence paths)
"""
from typing import Optional

from fastapi import Depends, FastAPI, Header, HTTPException

from common.config import load_config
from common.schemas import (
    Action, ActionResult, Alert, HostFeatures, NetFeatures, TimelineEvent, Verdict,
)
from engine.pipeline import Pipeline
from engine.store import Store


def _default_scorer(cfg: dict):
    try:
        from ml.scorer import Scorer
        return Scorer(cfg.get("ml", {}).get("model_dir", "ml/model"))
    except Exception:  # missing dependency or model: rules only
        return None


def create_app(cfg: Optional[dict] = None, db_path: Optional[str] = None, scorer=None) -> FastAPI:
    cfg = cfg or load_config()
    store = Store(db_path or cfg["engine"].get("db_path", "engine/ransomguard.db"))
    pipe = Pipeline(store, cfg, scorer if scorer is not None else _default_scorer(cfg))
    token = cfg["engine"]["token"]
    app = FastAPI(title="RansomGuard engine")
    app.state.pipeline = pipe

    def check_token(x_rg_token: str = Header(default="")) -> None:
        if x_rg_token != token:
            raise HTTPException(status_code=401, detail="bad or missing X-RG-Token")

    auth = [Depends(check_token)]

    @app.post("/v1/host-features", dependencies=auth)
    def post_host_features(hf: HostFeatures) -> dict:
        pipe.on_host_features(hf)
        return {"ok": True}

    @app.post("/v1/net-features", dependencies=auth)
    def post_net_features(nf: NetFeatures) -> dict:
        pipe.on_net_features(nf)
        return {"ok": True}

    @app.post("/v1/timeline", dependencies=auth)
    def post_timeline(events: list[TimelineEvent]) -> dict:
        for ev in events:
            store.add_timeline(ev)
        return {"ok": True, "count": len(events)}

    @app.get("/v1/actions", dependencies=auth, response_model=list[Action])
    def get_actions(host_id: str) -> list[Action]:
        return pipe.next_actions(host_id)

    @app.post("/v1/actions/{action_id}/result", dependencies=auth)
    def post_action_result(action_id: str, result: ActionResult) -> dict:
        if result.action_id != action_id:
            raise HTTPException(status_code=422, detail="action_id mismatch")
        if not pipe.on_action_result(result):
            raise HTTPException(status_code=404, detail="unknown action")
        return {"ok": True}

    @app.get("/v1/alerts", dependencies=auth, response_model=list[Alert])
    def get_alerts(status: Optional[str] = None, host_id: Optional[str] = None) -> list[Alert]:
        return store.list_alerts(status=status, host_id=host_id)

    @app.get("/v1/alerts/{alert_id}/timeline", dependencies=auth, response_model=list[TimelineEvent])
    def get_alert_timeline(alert_id: str) -> list[TimelineEvent]:
        if store.get_alert(alert_id) is None:
            raise HTTPException(status_code=404, detail="unknown alert")
        return store.list_timeline(alert_id)

    @app.post("/v1/alerts/{alert_id}/verdict", dependencies=auth)
    def post_verdict(alert_id: str, v: Verdict) -> dict:
        alert = pipe.verdict(alert_id, v.verdict)
        if alert is None:
            raise HTTPException(status_code=404, detail="unknown alert")
        return {"ok": True, "alert_id": alert_id, "verdict": v.verdict, "status": alert.status.value}

    @app.post("/v1/hosts/{host_id}/release", dependencies=auth)
    def release_host(host_id: str) -> dict:
        return {"ok": True, "host_id": host_id, "actions_queued": pipe.release_host(host_id)}

    # ---- extra read routes for the dashboard ----
    @app.get("/v1/hosts", dependencies=auth)
    def get_hosts() -> list[dict]:
        return pipe.hosts()

    @app.get("/v1/scores", dependencies=auth)
    def get_scores(host_id: Optional[str] = None, limit: int = 300) -> list[dict]:
        return store.list_scores(host_id, limit)

    @app.get("/v1/alerts/{alert_id}/actions", dependencies=auth)
    def get_alert_actions(alert_id: str) -> list[dict]:
        out = []
        for r in store.list_action_rows(alert_id):
            res = ActionResult.model_validate_json(r["result"]) if r["result"] else None
            out.append({"action": r["action"].model_dump(mode="json"), "status": r["status"],
                        "result": res.model_dump(mode="json") if res else None})
        return out

    return app


app = create_app()
