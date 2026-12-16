# Engine, sensor and dashboard (owner: C)

## Run order (three terminals on the server)

```bash
make engine                      # uvicorn engine.api:app --host 127.0.0.1 --port 8000 (real engine)
python -m netsensor.main         # Zeek logs -> POST /v1/net-features   (needs Zeek, see netsensor/README.md)
make dashboard                   # Streamlit on 0.0.0.0:8501 (LAN access; trusted network only)
```

The day-1 stub that always answers with example data is still available for A and B:
`uvicorn engine.stub_api:app --port 8000`.

## Optional config keys (defaults in code; add to `config.yaml` by PR approved by both others)

```yaml
engine:
  redeliver_seconds: 15        # an action sent to the agent with no result is sent again after this
  active_alert_windows: 6      # windows (x10 s) during which a new suspicious window joins the open alert
policy:
  calm_windows: 2              # MEDIUM: calm windows before the suspended process is resumed
netsensor:
  grace_seconds: 5             # wait after a window ends, Zeek writes its logs with a small delay
  zeek_log_dir: "netsensor/logs"
```

## How the engine decides

1. A `HostFeatures` window arrives (or late `NetFeatures` for it): host rules, network rules
   (same window; the best of the 3 neighbouring windows is used for the bonus and for CRITICAL), ML score.
2. `fusion.fuse` gives `risk` and `level` (LOW, MEDIUM, HIGH, CRITICAL). Every window is stored in `scores`.
3. MEDIUM or above joins the host's open alert (one alert per attack, `alert_id` stays the same,
   `risk` and `level` only go up) or creates a new one.
4. `policy.decide` queues the **next** step of the ladder; the step after it is queued only when the
   previous one has a result:

| Level | Ladder |
|---|---|
| MEDIUM | suspend (auto `resume` after 2 calm windows) |
| HIGH | suspend, kill, quarantine |
| CRITICAL | suspend, kill, quarantine, isolate |

A failed process step (for example "stale target") skips the remaining process steps; isolation is
still queued at CRITICAL. A canary hit gives risk 1 and CRITICAL. Alerts with no target process only get isolate.

## Analyst actions

- **Confirm:** status `confirmed`, everything stays.
- **False positive:** status `false_positive`, not-yet-sent steps are cancelled, `resume` /
  `release_quarantine` / `release_isolation` are queued for what was done, and the target is allowlisted
  (key = `exe::cmdline`; the plan says binary hash, but HostFeatures carries no hash, so upgrade this when
  the agent exposes one).
- **Release isolation** (`POST /v1/hosts/{id}/release`): same release actions for every open alert of the host.

## Extra routes (additive; add them to `docs/CONTRACTS.md` in the same PR)

| Route | Used by |
|---|---|
| `GET /v1/hosts` | Overview: state OK / alert (open, nothing done yet) / contained / isolated |
| `GET /v1/scores?host_id=&limit=` | Overview: risk over time |
| `GET /v1/alerts/{id}/actions` | Evidence page: each action, status, result, evidence path |
| `GET /v1/alerts?status=&host_id=` | filters (extra query parameters) |

## What A and B should know

- `GET /v1/actions?host_id=` returns **one ladder step at a time** and marks it delivered; if no result comes
  back within `redeliver_seconds` it is sent again, so the executor must be **idempotent** (suspending an
  already suspended process is fine; a second `kill` of a dead process returns `ok=false, "stale target"`).
- Always post an `ActionResult` (also on failure). `evidence_path` is shown on the Evidence page.
- Results are accepted only for delivered actions. Duplicate acknowledgements are idempotent:
  the first result remains authoritative and a replay does not repeat timeline events or advance
  the ladder a second time.
- Timeline: the engine writes `rule_fired` / `canary_hit` / `ml_anomaly` / `alert_raised` / `action_requested` /
  `action_done` / `verdict` / `released`. The agent may post `canary_hit` and `burst` through `POST /v1/timeline`;
  "time to detect" starts at the first suspicious event (the window start of the first flagged window).
- A missing or broken `ml.scorer` never stops the engine: it uses `ml_score = 0` and writes one warning event.

## To verify on day 1

- Zeek's JSON field names and SMB action names (checklist in `netsensor/README.md`).
- The 10 s alignment between the agent's windows and the sensor's windows (both use `common/timeutil.py`).
- Samba must not use SMB encryption, or Zeek sees nothing useful.
- The API rejects invalid IP addresses, negative feature counters, non-finite values, and windows
  that do not align to the shared 10-second UTC contract. Endpoint handlers are async so the
  service does not depend on a synchronous worker-thread bridge.
