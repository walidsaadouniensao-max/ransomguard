"""Owner: C. Engine API STUB (day 1).

Every C10 route exists and answers with valid data, so A and B can integrate
from day 2. C replaces the stub bodies with the real engine (rules, fusion,
policy, store) without changing the routes or the schemas.

Run:  uvicorn engine.stub_api:app --port 8000

Kept for A and B to integrate against; the real engine is engine/api.py.
"""
import json
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException

from common.config import load_config
from common.schemas import (
    Action, ActionResult, Alert, HostFeatures, NetFeatures, TimelineEvent, Verdict,
)

EXAMPLES = Path(__file__).resolve().parent.parent / "contracts" / "examples"
app = FastAPI(title="RansomGuard engine (stub)")


def example(name: str) -> dict:
    return json.loads((EXAMPLES / f"{name}.json").read_text())


async def check_token(x_rg_token: str = Header(default="")) -> None:
    if x_rg_token != load_config()["engine"]["token"]:
        raise HTTPException(status_code=401, detail="bad or missing X-RG-Token")


auth = [Depends(check_token)]


@app.post("/v1/host-features", dependencies=auth)
async def post_host_features(hf: HostFeatures) -> dict:
    return {"ok": True}


@app.post("/v1/net-features", dependencies=auth)
async def post_net_features(nf: NetFeatures) -> dict:
    return {"ok": True}


@app.post("/v1/timeline", dependencies=auth)
async def post_timeline(events: list[TimelineEvent]) -> dict:
    return {"ok": True, "count": len(events)}


@app.get("/v1/actions", dependencies=auth, response_model=list[Action])
async def get_actions(host_id: str, demo: bool = False) -> list[dict]:
    # Empty by default so a polling agent does not execute fake actions.
    # Pass ?demo=1 to receive the example action.
    return [example("action")] if demo else []


@app.post("/v1/actions/{action_id}/result", dependencies=auth)
async def post_action_result(action_id: str, result: ActionResult) -> dict:
    return {"ok": True}


@app.get("/v1/alerts", dependencies=auth, response_model=list[Alert])
async def get_alerts() -> list[dict]:
    return [example("alert")]


@app.get("/v1/alerts/{alert_id}/timeline", dependencies=auth, response_model=list[TimelineEvent])
async def get_alert_timeline(alert_id: str) -> list[dict]:
    return [example("timeline_event")]


@app.post("/v1/alerts/{alert_id}/verdict", dependencies=auth)
async def post_verdict(alert_id: str, v: Verdict) -> dict:
    return {"ok": True, "alert_id": alert_id, "verdict": v.verdict}


@app.post("/v1/hosts/{host_id}/release", dependencies=auth)
async def release_host(host_id: str) -> dict:
    return {"ok": True, "host_id": host_id}
