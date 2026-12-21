# Contracts

All models live in `common/schemas.py`; one valid example per model is in `contracts/examples/`.

| # | Contract | Producer -> Consumer | Model / example |
|---|---|---|---|
| C1 | HostFeatures | B (agent) -> C (engine), A (training) | `HostFeatures` / `host_features.json` |
| C2 | ProcRef | B -> C, A | `ProcRef` / `proc_ref.json` |
| C3 | NetFeatures | C (netsensor) -> C (engine) | `NetFeatures` / `net_features.json` |
| C4 | Host <-> IP map | `config.yaml` `hosts:` | engine joins C1 and C3 with it |
| C5 | FEATURE_ORDER and model files | A -> C | `FEATURE_ORDER`, `ModelMeta` / `model_meta.json`, `ml/model/meta.json`, `ml.scorer.Scorer` |
| C6 | Alert | C (engine) -> dashboard, A (eval) | `Alert` / `alert.json` |
| C7 | Action | C (engine) -> A (executor, via the agent) | `Action` / `action.json` |
| C8 | ActionResult | A (executor) -> C (engine) | `ActionResult` / `action_result.json` |
| C9 | TimelineEvent | everyone -> engine -> dashboard | `TimelineEvent` / `timeline_event.json` |
| C10 | REST API | C serves; B, A and the dashboard call | `engine/api.py` (all calls carry `X-RG-Token`: agent token, or the analyst token for verdict, release, allowlist and reads; see docs/ENGINE.md, Tokens) |
| C11 | Time and windows | everyone | `common/timeutil.py` |

## C10 routes

| Route | Body / response |
|---|---|
| `POST /v1/host-features` | `HostFeatures` |
| `POST /v1/net-features` | `NetFeatures` |
| `POST /v1/timeline` | `list[TimelineEvent]` |
| `GET /v1/actions?host_id=` | `list[Action]` (add `&demo=1` on the stub to get the example action) |
| `POST /v1/actions/{id}/result` | `ActionResult` |
| `GET /v1/alerts` | `list[Alert]` |
| `GET /v1/alerts/{id}/timeline` | `list[TimelineEvent]` |
| `POST /v1/alerts/{id}/verdict` | `{"verdict": "confirmed" or "false_positive"}` |
| `POST /v1/hosts/{id}/release` | releases isolation and quarantine for the host |

### Extra read routes (additive, used by the dashboard; see docs/ENGINE.md)

| Route | Response |
|---|---|
| `GET /v1/hosts` | `[{host_id, last_seen, last_received, state, open_alerts}]`, state = OK / alert / contained / isolated |
| `GET /v1/scores?host_id=&limit=` | risk per evaluated window |
| `GET /v1/alerts/{id}/actions` | `[{action, status, result}]` |
| `GET /v1/alerts?status=&host_id=` | optional filters on `GET /v1/alerts` |
| `GET /v1/status` | `{ok, server_time, ml, separate_analyst_token}`, ml = on / stub / off / error |
| `GET /v1/allowlist` | `[{key, added_at}]` (targets marked false positive) |
| `DELETE /v1/allowlist?key=` | `{ok, key}`, 404 if the key is not listed |

`GET /v1/alerts/{id}/timeline` also returns the suspicious events that led to the alert
(`rule_fired`, `canary_hit`, `ml_anomaly`, and agent `canary_hit` / `burst` / fast-path `action_done`
events posted without an `alert_id`): the engine links them to the alert of that host.

## Frozen on day 1
`FEATURE_ORDER`, the HostFeatures and NetFeatures columns, the Action types, the route list,
the time rule. Change them only with both other members' approval.
