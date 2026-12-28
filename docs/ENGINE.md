# Engine, sensor and dashboard (owner: C)

## Run order (three terminals on the server)

```bash
make engine                      # uvicorn engine.api:app --host 127.0.0.1 --port 8000 (real engine)
python -m netsensor.main         # Zeek logs -> POST /v1/net-features   (needs Zeek, see netsensor/README.md)
make dashboard                   # Streamlit on 127.0.0.1:8501 (this machine only: no login, it can release containment)
```

The day-1 stub that always answers with example data is still available for A and B:
`uvicorn engine.stub_api:app --port 8000`.

## Optional config keys (defaults in code; add to `config.yaml` by PR approved by both others)

```yaml
engine:
  analyst_token: "..."         # better: env RG_ANALYST_TOKEN on the engine, the dashboard and eval (see Tokens)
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
   `risk` and `level` only go up, one reason per rule with the highest value) or creates a new one.
   A **different process** gets an alert of its own when the alert's process was already stopped
   (suspend or kill done, or a process step failed) before the window started: a second encryptor
   is contained too, and the window in which the first one was stopped never blames a bystander.
   A process that was **resumed** (calm windows, or a release) and attacks again gets a HIGH alert:
   calm windows while it was suspended prove nothing, so MEDIUM cannot loop suspend/resume.
4. `policy.decide` queues the **next** step of the ladder; the step after it is queued only when the
   previous one has a result:

| Level | Ladder |
|---|---|
| MEDIUM | suspend (auto `resume` after 2 calm windows, but never after a ransom note: the analyst decides; attacks again after a resume = HIGH) |
| HIGH | suspend, kill, quarantine |
| CRITICAL | suspend, kill, quarantine, isolate |

A failed process step (for example "stale target") skips the remaining process steps; isolation is
still queued at CRITICAL. A canary hit gives risk 1 and CRITICAL. Alerts with no target process only get isolate.

Without a trained model (ml/model holds only the stub meta.json) ml_score is 0 and host rules alone give
at most risk 0.5 (w_host): only a canary hit or network evidence goes above MEDIUM. The engine logs it at
start-up and `GET /v1/status` reports `ml: stub | off | error | on`; the dashboard shows it.

## Analyst actions

- **Confirm:** status `confirmed`, everything stays. On an alert that was released or marked false
  positive, Confirm puts containment back: releases not sent yet are cancelled, the target leaves the
  allowlist, and the steps that were released are queued again.
- **False positive:** status `false_positive`, not-yet-sent steps are cancelled, `resume` /
  `release_quarantine` / `release_isolation` are queued for what was done, and the target is allowlisted
  (key = `exe::cmdline`; the plan says binary hash, but HostFeatures carries no hash, so upgrade this when
  the agent exposes one). `release_isolation` is skipped while another active alert of the host still
  needs the isolation.
- **Release isolation** (`POST /v1/hosts/{id}/release`): same release actions for every open alert of the
  host (one `release_isolation` per host). Isolation in force is always released, even when the alert
  that asked for it is already closed.
- A step that was already sent when the analyst gave the verdict or released the host gets its release
  as soon as its result comes back.
- **Allowlist:** `GET /v1/allowlist` lists it, `DELETE /v1/allowlist?key=` removes one entry (dashboard:
  Alerts page, Allowlist).

## Tokens

- **Agent token** (`engine.token`, env `RG_TOKEN`): the agent and the sensor. Allows posting features,
  timeline events and action results, and polling actions. This is the only token on the victim.
- **Analyst token** (`engine.analyst_token`, env `RG_ANALYST_TOKEN`): dashboard and eval. Allows everything,
  including verdicts, release, the allowlist and the read routes. Without it, the agent token is also the
  analyst token (one token for everything, as before), and anything that steals it on the victim can
  mark its own alert as a false positive or release containment.
- An empty token is refused at start-up; the default `change-me` is accepted with a warning.

## Dashboard

`make dashboard` (or `python -m streamlit run dashboard/app.py` from the repository root,
Streamlit 1.66 or newer). Four pages, tabs in the top bar, each refreshed every 2 s. The top
bar also says whether the engine answers and whether the ML model is loaded.

- **Overview**: a banner for the newest open alert (level and status, the process, time to
  detect and to contain, the four response steps suspend, kill, quarantine, isolate and where
  each stands, buttons to review or confirm it). With no open alert the banner says "All hosts
  clear", or "No signal from ..." when an agent missed 3 windows. Below: what tripped (each
  rule's value against its limit), the hosts (Clear, Alert open, Contained, Isolated, No signal,
  Never reported) and the open alerts, the risk of each host over time.
- **Alerts**: every alert; for one alert the same banner, what tripped, the analyst buttons
  (confirm, false positive, release) and the allowlist.
- **Timeline**: one alert's attack timeline (signs, alert, response steps, analyst) with the
  time to detect and to contain.
- **Evidence**: the response steps of an alert and the evidence files under `quarantine/`.

Colours: red = alarm (High or Critical, canary, a step failed, no signal), amber = Medium or a
rule tripped or a step on its way, green = agent reporting, blue = containment in place. The
look lives in `dashboard/ui.py`, the theme in `.streamlit/config.toml`, the font (IBM Plex
Sans, SIL Open Font License) in `dashboard/static/fonts`.

## Extra routes (additive; add them to `docs/CONTRACTS.md` in the same PR)

| Route | Used by |
|---|---|
| `GET /v1/hosts` | Overview: state OK / alert (open, nothing done yet) / contained / isolated, `last_seen` (newest window, agent clock), `last_received` (engine clock) |
| `GET /v1/scores?host_id=&limit=` | Overview: risk per host |
| `GET /v1/alerts/{id}/actions` | Evidence page: each action, status, result, evidence path |
| `GET /v1/alerts?status=&host_id=` | filters (extra query parameters) |
| `GET /v1/status` | top bar and footer: ML state, whether the analyst token is separate |
| `GET /v1/allowlist`, `DELETE /v1/allowlist?key=` | Alerts page: allowlisted targets, remove one |

## What A and B should know

- `GET /v1/actions?host_id=` returns **one ladder step at a time** and marks it delivered; if no result comes
  back within `redeliver_seconds` it is sent again, so the executor must be **idempotent** (suspending an
  already suspended process is fine; a second `kill` of a dead process returns `ok=false, "stale target"`).
- Always post an `ActionResult` (also on failure). `evidence_path` is shown on the Evidence page.
- `POST /v1/timeline` is all or nothing: one invalid event and nothing of the batch is stored.
- The agent's own fast-path actions are posted as `action_done` without an `alert_id`: the engine links
  them to the alert like the suspicious events. Put `action_type` and `ok` in `data` (the dashboard's
  time to contain reads them).
- Timestamps: windows, agent events and action results use the VM clock, engine events (`alert_raised`,
  `action_requested`, verdicts) the engine's. Keep the VM clock synced (VirtualBox time sync or NTP);
  the dashboard warns when the two differ by 10 s or more.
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
