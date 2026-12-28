# RansomGuard: detailed 1-week plan (option C + automated response)

**Goal:** a cross-platform agent (Ubuntu first, Windows second) that detects ransomware-like behaviour on a host and on the network. It scores each 10 s window with **rules + an anomaly model trained on normal activity only**, and **responds automatically**: suspend, then kill, then quarantine while keeping evidence, then isolate the host from the network. A dashboard shows the alerts, the timeline of the attack and the actions taken, and lets an analyst confirm or reverse them afterwards.

**Team:** A = ML + response actions + evaluation · B = host agent + simulator · C = network sensor + engine + dashboard.

**Safety rules (non-negotiable):**
- No real malware. The simulator only touches `testlab/`.
- The agent runs as root/Administrator, so **test in a VM first**, never on your personal laptop with isolation enabled.
- Quarantine means **move + lock, never delete**.

---

## 1. Architecture

```mermaid
flowchart LR
  subgraph VICTIM["Victim host (Ubuntu VM · Windows optional) — runs as root/admin"]
    SIM["simulator/ransim.py<br/>(test only)"]
    FS["collector_fs<br/>watchdog file events"]
    PROC["collector_proc<br/>psutil per-process I/O"]
    CAN["canary files"]
    FEAT["agent/features.py<br/>10 s windows → HostFeatures"]
    RESP["response/executor.py<br/>suspend · kill · quarantine · isolate"]
    SIM -. writes files .-> FS
    CAN --> FS
    FS --> FEAT
    PROC --> FEAT
    FEAT -- "fast path: canary hit → suspend" --> RESP
  end

  subgraph SERVER["Server (host machine · Docker)"]
    SMB["Samba share"]
    ZEEK["Zeek (Docker, live)<br/>conn · dns · smb_files"]
    NET["netsensor/net_features.py<br/>→ NetFeatures"]
    API["engine/api.py (FastAPI)"]
    RULES["engine/rules.py"]
    ML["ml/scorer.py<br/>Isolation Forest"]
    FUS["engine/fusion.py<br/>risk + level + policy"]
    DB[("SQLite<br/>alerts · timeline · actions")]
    DASH["dashboard/app.py<br/>Streamlit"]
    SMB --- ZEEK --> NET
    API --> RULES --> FUS
    API --> ML --> FUS
    FUS --> DB
    DASH <-- "GET /v1/* · verdicts · release" --> API
  end

  FEAT -- "POST /v1/host-features (every 10 s)" --> API
  NET -- "POST /v1/net-features" --> API
  RESP -- "GET /v1/actions (poll 1 s) · POST result" --> API
  VICTIM -- "SMB traffic" --> SMB
```

A PNG/SVG version for the report is attached separately (`ransomguard-architecture.png`).

**Data flow in one sentence:** every 10 s the agent and the network sensor post feature windows to the engine. The engine scores them (rules + ML), stores an alert and queues response actions. The agent polls for these actions, executes them and reports back, and the dashboard reads everything through the API.

## 2. Lab setup (fits on 8 GB of RAM)

| Machine | Runs | Notes |
|---|---|---|
| **Server** = your host machine (Ubuntu or WSL2 + Docker) | engine + SQLite, dashboard, Samba share, Zeek in Docker (`--network host`, capturing on the VM network interface, e.g. `vboxnet0`) | Zeek runs on the file server, so it sees the SMB traffic directly. No mirror port needed |
| **Victim** = Ubuntu 24.04 VM (2 GB RAM, host-only network) | agent as a root `systemd` service, simulator, the share mounted at `/mnt/share` (cifs) | Take a **snapshot** before the first attack test. The evaluation runs inside this VM: do not restore between runs (`eval/eval-lab.sh`) |
| Victim 2 (optional) = Windows VM | agent as an Administrator service | Only on day 6 if time allows. Without a Windows VM, test Windows features with isolation **disabled** |

## 3. Repository layout and owners

```
ransomguard/
├── common/            # SHARED, frozen on day 1. Changes only by a PR approved by the 2 others
│   ├── schemas.py     # pydantic models: every contract in § 4
│   ├── config.py      # loads config.yaml
│   └── timeutil.py    # now_utc() -> float (epoch seconds, UTC)
├── contracts/examples/*.json   # one valid example per schema (used by contract tests)
├── config.yaml        # windows, thresholds, URLs, token, paths, allowlist
├── agent/             # B
│   ├── collector_fs.py  collector_proc.py  canary.py  features.py  client.py  main.py
├── simulator/         # B   ransim.py  benign.py
├── response/          # A   executor.py  actions_linux.py  actions_windows.py  quarantine.py  isolate.py  safety.py
├── ml/                # A   record_baseline.py  train_iforest.ipynb  scorer.py  clear_experiment.ipynb (stretch)
├── netsensor/         # C   docker-compose.yml (zeek)  zeek/local.zeek  net_features.py  main.py
├── engine/            # C   api.py  rules.py  fusion.py  policy.py  store.py
├── dashboard/         # C   app.py
├── eval/              # A   scenarios.yaml  run_eval.py  metrics.py  eval-lab.sh
├── deploy/            # B   ransomguard-agent.service (Linux)  install_windows.ps1  lab/ (docker compose)
└── tests/             # everyone: unit/ + contract/ + e2e/
```

### File reference

| File | Owner | What it does | Day |
|---|---|---|---|
| `common/schemas.py` | All | Pydantic models for every contract (HostFeatures, ProcRef, NetFeatures, Alert, Action, ActionResult, TimelineEvent) | 1 |
| `common/config.py` | All | Loads and validates `config.yaml`, gives every module the same settings | 1 |
| `common/timeutil.py` | All | `now_utc()` and `window_start(ts)`, so everyone uses the same UTC 10 s windows | 1 |
| `contracts/examples/*.json` | All | One valid example per schema, used by the contract tests and the API stub | 1 |
| `config.yaml` | All | Watched dirs, thresholds, rule scores, fusion weights, engine URL, token, host↔IP map, protected processes | 1 |
| `agent/collector_fs.py` | B | watchdog observer: puts file create/modify/delete/rename events on a queue | 1-2 |
| `agent/collector_proc.py` | B | psutil sampler every 1 s: per-process write-byte deltas, exe, cmdline, user | 2 |
| `agent/canary.py` | B | Places hidden decoy files, re-creates them, flags any event on them | 2 |
| `agent/features.py` | B | Turns events + process samples into one `HostFeatures` per 10 s window (counts, entropy, canary hits, top writers). **The only feature code, also used for ML training** | 2-3 |
| `agent/client.py` | B | Talks to the engine API: posts features and timeline events, polls actions, keeps a retry queue on disk | 3 |
| `agent/main.py` | B | Agent entry point: window loop, canary fast path (local suspend), action poll loop → executor | 3-4 |
| `simulator/ransim.py` | B | Safe ransomware simulator: encrypts dummy files in `testlab/` only (fast / slow / smb / intermittent), ransom note, `--decrypt` | 1 |
| `simulator/benign.py` | B | Normal-activity generator: office edits, 7-Zip/tar, rsync backup, bulk copy | 1 |
| `deploy/ransomguard-agent.service` | B | systemd unit to run the agent as root with auto-restart (Ubuntu) | 4 |
| `deploy/install_windows.ps1` | B | Installs the agent as a SYSTEM service on Windows | 5-6 |
| `response/safety.py` | A | Refuses dangerous actions: protected/system processes, the agent itself, stale PID (create_time mismatch), interpreters | 1 |
| `response/actions_linux.py` | A | suspend / resume / kill via psutil, isolate / release via nftables | 1-2 |
| `response/actions_windows.py` | A | Same functions for Windows: psutil + `netsh advfirewall` | 4 |
| `response/quarantine.py` | A | Collects evidence (process.json, hash, files touched), moves the binary or script to `quarantine/<alert_id>/`, locks it; can restore it | 2 |
| `response/isolate.py` | A | OS-independent wrapper: isolate the host except the engine IP, and release it | 2 |
| `response/executor.py` | A | `execute(Action) -> ActionResult`: dispatches by OS, always through safety.py | 3 |
| `ml/record_baseline.py` | A | Runs B's features.py in record mode and writes normal-activity HostFeatures to JSONL | 2 |
| `ml/train_iforest.ipynb` | A | Trains the Isolation Forest on normal data, calibrates thresholds, exports the model | 3 |
| `ml/scorer.py` | A | `Scorer(model_dir).score(HostFeatures) -> float` in [0, 1]; stub returning 0.0 on day 1 | 1 → 3 |
| `ml/model/iforest.joblib` + `meta.json` | A | Trained model + feature order, transform, thresholds, sklearn version | 3 |
| `ml/clear_experiment.ipynb` | A | Stretch: supervised model on a CLEAR subset (I/O-rate features) | 6 |
| `netsensor/docker-compose.yml` | C | Runs Zeek live in Docker on the server's network interface | 1 |
| `netsensor/zeek/local.zeek` | C | Zeek config: JSON logs, SMB and DNS analysers | 1 |
| `netsensor/net_features.py` | C | Tails Zeek `smb_files`/`dns`/`conn` logs, builds `NetFeatures` per host IP and 10 s window | 2 |
| `netsensor/main.py` | C | Network sensor entry point: runs net_features and posts to the engine | 2 |
| `engine/api.py` | C | FastAPI server with every `/v1/*` route (stub on day 1, real on day 3) | 1 → 3 |
| `engine/store.py` | C | SQLite tables: features, alerts, actions, timeline, allowlist | 2 |
| `engine/rules.py` | C | Host and network rules from config, combined score + reasons | 3 |
| `engine/fusion.py` | C | Combines rules + ML + correlation bonus into risk and level | 3 |
| `engine/policy.py` | C | Turns a level into actions (suspend / kill / quarantine / isolate / auto-resume) and queues them | 3-4 |
| `dashboard/app.py` | C | Streamlit: overview, alerts with Confirm / False positive / Release, attack timeline, evidence | 4-5 |
| `eval/scenarios.yaml` | A | List of benign and attack test runs to execute | 5 |
| `eval/run_eval.py` | A | Runs scenarios, pulls alerts/actions from the API, computes detection rate, FP/hour, time to detect/contain, files lost | 5 |
| `eval/eval-lab.sh` | A | Whole evaluation from the VM, one file per run; `run_eval.py report` prints the comparison tables | 6 |
| `tests/unit/` | All | Unit tests for each module (each owner tests their own files) | 1-5 |
| `tests/contract/` | All | Checks producers' output and consumers' input against the schemas and examples | 1-5 |
| `tests/e2e/` | All | Full scenario: simulator → alert → automatic response → dashboard | 4-5 |
| `.github/workflows/ci.yml` | C | Runs unit + contract tests on every PR | 1 |
| `requirements.txt` | All | pydantic, fastapi, uvicorn, requests, watchdog, psutil, cryptography, scikit-learn, joblib, pandas, streamlit, pytest | 1 |
| `README.md` | All | How to install the lab, run each component and reproduce the results | 7 |

## 4. Shared contracts: where your work joins up

All the schemas live in `common/schemas.py` (pydantic v2), and each one has an example in `contracts/examples/`. **The producer's tests must validate their output against the schema, and the consumer's tests must load the example.** That is how we catch mismatches before integration.

| # | Contract | Producer → Consumer | Key fields |
|---|---|---|---|
| **C1** | `HostFeatures` | B (agent) → C (engine), A (training) | `host_id, window_start, window_end, files_modified, files_created, files_deleted, files_renamed, ext_changes, distinct_dirs, bytes_written, mean_write_entropy, high_entropy_writes, canary_hits, ransom_note_seen, top_procs: list[ProcRef], agent_version` |
| **C2** | `ProcRef` | B → C, A | `pid, create_time, name, exe, cmdline, username, write_bytes, files_touched`. **`(host_id, pid, create_time)` identifies a process.** Never act on a PID alone: PIDs get reused |
| **C3** | `NetFeatures` | C (netsensor) → C (engine) | `host_ip, window_start, window_end, smb_write_ops, smb_rename_ops, smb_delete_ops, smb_distinct_files, smb_bytes, dns_queries, dns_nxdomain_ratio, new_dst_ips` |
| **C4** | Host ↔ IP map | `config.yaml` `hosts:` | `host_id: {ips: [...], os: linux\|windows}`. The engine joins C1 and C3 with it |
| **C5** | `FEATURE_ORDER` + model files | A → C | `ml/model/iforest.joblib`, `ml/model/meta.json` (`feature_order`, `transform: log1p+standard`, `thr_low`, `thr_high`, `trained_on`, `sklearn_version`). API: `ml.scorer.Scorer(model_dir).score(hf: HostFeatures) -> float` in [0, 1] |
| **C6** | `Alert` | C (engine) → dashboard, A (eval) | `alert_id, host_id, window_start, risk, level (LOW/MEDIUM/HIGH/CRITICAL), host_rule_score, net_rule_score, ml_score, reasons: list[str], target: ProcRef \| None, status (open/contained/confirmed/false_positive/released)` |
| **C7** | `Action` | C (engine) → A (executor, via the agent) | `action_id, alert_id, host_id, type (suspend/resume/kill/quarantine/release_quarantine/isolate/release_isolation), target: ProcRef \| None, created_at` |
| **C8** | `ActionResult` | A (executor) → C (engine) | `action_id, ok, detail, evidence_path, finished_at` |
| **C9** | `TimelineEvent` | everyone → engine → dashboard | `ts, host_id, alert_id?, kind (canary_hit, burst, rule_fired, ml_anomaly, alert_raised, action_requested, action_done, verdict, released), summary, data: dict` |
| **C10** | REST API | C serves; B, A and the dashboard call | `POST /v1/host-features` (C1) · `POST /v1/net-features` (C3) · `POST /v1/timeline` (C9 list) · `GET /v1/actions?host_id=` → list[C7] · `POST /v1/actions/{id}/result` (C8) · `GET /v1/alerts` · `GET /v1/alerts/{id}/timeline` · `POST /v1/alerts/{id}/verdict {confirmed\|false_positive}` · `POST /v1/hosts/{id}/release`. Every call carries the header `X-RG-Token` |
| **C11** | Time and windows | everyone | UTC epoch floats, 10 s windows aligned on multiples of 10 (`window_start = floor(ts/10)*10`) |

## 5. Detection and response logic (decided once, implemented by C and A)

**Rules (`engine/rules.py`).** Each rule has a score, and the rule scores combine as `1 − Π(1 − s)`:

| Host rule | Score | Network rule | Score |
|---|---|---|---|
| `canary_hits ≥ 1` | 0.95 | `smb_rename_ops ≥ 20` | 0.6 |
| `ransom_note_seen` | 0.6 | `smb_write_ops ≥ 50` | 0.4 |
| `ext_changes ≥ 20` | 0.6 | `smb_distinct_files ≥ 40` | 0.4 |
| `high_entropy_writes ≥ 15` | 0.5 | `dns_nxdomain_ratio ≥ 0.5` | 0.2 |
| `files_modified ≥ 100` | 0.3 | | |

All thresholds live in `config.yaml`. They get tuned on day 5 with the benign scenarios.

**Fusion (`engine/fusion.py`):** `risk = 0.5*host_rules + 0.2*net_rules + 0.3*ml`. Then +0.2 if `host_rules ≥ 0.5` and `net_rules ≥ 0.5` in the same or an adjacent window. The result is capped at 1. A canary hit sets `risk = 1`.
Levels: **MEDIUM ≥ 0.4**, **HIGH ≥ 0.7**, **CRITICAL** = HIGH plus network evidence (net_rules ≥ 0.5) or a canary hit.

**Response policy (`engine/policy.py` decides, `response/executor.py` executes):**

| Level | Automatic actions |
|---|---|
| MEDIUM | `suspend` the target process and re-evaluate the next 2 windows. If the risk drops, `resume` it automatically, unless a ransom note was seen (then the analyst decides). If it rises, escalate |
| HIGH | `suspend` → collect evidence → `kill` → `quarantine` |
| CRITICAL | HIGH + `isolate` the host (all traffic blocked except to the engine) |
| Canary hit (agent fast path) | The agent suspends the top writer **locally, without waiting for the engine**, then reports. The engine continues with HIGH or CRITICAL |

**Safety (`response/safety.py`, owner A). Every action goes through it:**
- **Never touch:** PID 0/1, the agent itself, its parent, and a protected list (`systemd, sshd, Xorg, gnome-shell, dockerd` / `System, csrss.exe, lsass.exe, wininit.exe, services.exe, explorer.exe, winlogon.exe`) from `config.yaml`.
- Check `(pid, create_time)` before every action. If they don't match, the action is reported as `ok=false, detail="stale target"`.
- **Interpreters:** if `exe` is `python*`, `bash`, `sh`, `node`, `perl`, `powershell` or `pwsh`, quarantine the **script found in `cmdline`**, never the interpreter (otherwise you would quarantine `/usr/bin/python3`).
- **Evidence before kill** in `quarantine/<alert_id>/`: `process.json` (ProcRef + parent tree, open files, connections), `files_touched.txt`, the SHA-256 of the binary or script, and the moved file with permissions removed (Linux `chmod 000`; Windows `icacls /inheritance:r /deny *S-1-1-0:(RX)`).
- **Isolation:** Linux uses an nftables table `ransomguard` that drops everything except loopback and the engine IP:port. Windows uses `netsh advfirewall` to block in and out, plus an allow rule for the engine, after saving the previous policy. Isolation is always reversible through `release_isolation`.

**Analyst afterwards (dashboard):** "Confirm" marks the alert as confirmed and keeps everything. "False positive" sends `release_quarantine` and `release_isolation` (and `resume` if the process is still suspended), and adds the program (`exe::cmdline`, see `docs/ENGINE.md`) to the allowlist.

## 6. Tasks per member

### Member A: ML, response actions, evaluation

**A1. Response actions (days 1-3)**
1. `response/safety.py`: `check(target: ProcRef, cfg) -> None | str` (returns the refusal reason). Unit tests: PID 1, the agent's own PID, an interpreter script, a stale create_time.
2. `actions_linux.py` / `actions_windows.py` with the same functions: `suspend(p)`, `resume(p)`, `kill(p)`, `isolate(engine_ip, port)`, `release_isolation()`. Use psutil for process control (it works on both OSes) and nftables / netsh for isolation.
3. `quarantine.py`: `quarantine(target, alert_id, files_touched) -> evidence_path` and `release_quarantine(alert_id)`.
4. `executor.py`: `execute(action: Action) -> ActionResult` (dispatch by OS, through safety). B calls it from the agent's poll loop (**integration point with B**).
5. Tests: a dummy `sleep`/python process gets suspended, killed and its script quarantined. Isolation is tested in the VM only, with an automatic release after 30 s as a safety net during testing.

**A2. Baseline + anomaly model (days 2-4)**
1. `ml/record_baseline.py`: runs B's `features.py` in record mode and writes `HostFeatures` as JSONL. **Never compute features with your own code**: use B's module, so training and live features are identical (**integration point with B**).
2. Record at least 6 h of normal activity, if possible on 2-3 machines: office work, browsing, `git clone`, `apt upgrade`, compiling, plus `benign.py` profiles (7-Zip/tar of large folders, rsync backup, photo copies). Keep 20 % aside for the threshold.
3. `train_iforest.ipynb` (Colab or local): features in `FEATURE_ORDER`, `log1p` + `StandardScaler`, `IsolationForest(n_estimators=200, contamination="auto", random_state=42)`. Calibrate `thr_low` = 95th and `thr_high` = 99.9th percentile of the anomaly scores on the held-out benign data. `score = clip((s − thr_low)/(thr_high − thr_low), 0, 1)`.
4. `ml/scorer.py`: `Scorer(model_dir).score(hf) -> float`. Until the real model exists on day 3, ship a **stub model** on day 1 that returns 0.0, so C can integrate early (**integration point with C**).

**A3. Evaluation (days 5-6)**
1. `eval/scenarios.yaml`: benign (office, 7-Zip, backup, apt upgrade) × 3 runs, attacks (`fast`, `slow --delay 2`, `smb`, `intermittent`) × 3 runs each.
2. `run_eval.py`: for each run it starts the scenario on restored lab files (`eval/eval-lab.sh`; no snapshot restore, the script runs in the VM) and pulls the alerts and actions from the API. It computes: detection rate, false positives per hour of benign activity, **time to detect**, **time to contain** (until kill), **files encrypted before containment**.
3. Comparison table: rules only / ML only / rules + ML / + network bonus.

**A4. Stretch: CLEAR experiment (only if A1-A3 are done)**
In Colab, take a subset of [CLEAR](https://www.kaggle.com/datasets/johndoenvme/clear-command-level-annotated-ransomware) and derive per-window I/O features (write ops/s, bytes written/s, write/read ratio). Train a supervised classifier and report the results. Integrate it only if you can compute the same features from psutil I/O counters. Otherwise, it stays as a separate experiment in the report.

### Member B: host agent + simulator

**B1. Simulator (day 1)**
1. `simulator/ransim.py --root testlab/ --mode fast|slow|smb|intermittent [--delay s] [--decrypt]`: generates 300 dummy files, encrypts them with `cryptography.Fernet`, renames them to `.locked` and writes `README_RESTORE.txt`. It **refuses any path outside `--root`** (resolved path, symlinks blocked). `intermittent` only encrypts the first 4 KB of each file.
2. `benign.py --profile office|compress|backup|copy`.
3. Tests: the path guard works, `--decrypt` restores everything.

**B2. Collectors and features (days 1-3)**
1. `collector_fs.py`: watchdog observer on the `config.watch_dirs` (+ `/mnt/share`) that puts `(ts, kind, path, dest_path)` on a queue.
2. `collector_proc.py`: every 1 s it gets `psutil.process_iter(['pid','create_time','name','exe','cmdline','username','io_counters'])` and computes the write_bytes delta for each process. On Linux, root is needed to read other users' io_counters.
3. **Attribution** (watchdog doesn't tell you which process wrote a file): `top_procs` = the top 3 processes by write delta in the window, with their open files under the watched dirs listed when available. Document this limit.
4. `canary.py`: places hidden decoys (`.~budget_2026.xlsx`, `000_contracts.docx`) in each watched dir, re-creates them after a release, and flags any event on them.
5. `features.py`: `build_window(events, proc_samples, window_start) -> HostFeatures`. Entropy = Shannon entropy of the first 64 KB of up to 20 modified files per window, skipping already-compressed extensions (`.zip .7z .gz .jpg .png .mp4 .pdf`) and counting files with entropy > 7.5 as high-entropy writes.
6. Tests: fixture events → exact feature values; the output validates against `HostFeatures` (contract test).

**B3. Agent runtime (days 3-4)**
1. `client.py`: posts HostFeatures and TimelineEvents, with a retry queue on disk if the engine is down.
2. `main.py`: windows loop; canary **fast path** (call A's `executor.execute(Action(type="suspend", ...))` locally); a poll loop on `GET /v1/actions` every 1 s → `executor.execute` → `POST result` (**integration point with A and C**).
3. `deploy/ransomguard-agent.service` (systemd, `User=root`, `Restart=always`), and on day 6 `install_windows.ps1` (scheduled task as SYSTEM, or NSSM service).

### Member C: network sensor, engine, dashboard

**C1. Network sensor (days 1-2)**
1. `netsensor/docker-compose.yml`: image `zeek/zeek`, `network_mode: host`, `zeek -i <iface> local` with JSON logs written to `./logs`. `local.zeek` loads `policy/tuning/json-logs`, `base/protocols/smb` and `base/protocols/dns`.
2. Samba share on the server (`apt install samba`, share `/srv/share`).
3. `net_features.py`: tails `smb_files.log`, `dns.log` and `conn.log`, aggregates per `(host_ip, 10 s window)` into `NetFeatures` (mapping `SMB::FILE_WRITE / FILE_RENAME / FILE_DELETE`) and posts it to the engine.
4. Tests: a recorded fixture log gives exact NetFeatures; a contract test.

**C2. Engine (days 1-4)**
1. **Day 1:** an `api.py` stub with every C10 route, answering with the example JSON files, so A and B can integrate from day 2.
2. `store.py`: SQLite tables `host_features, net_features, alerts, actions, timeline, allowlist`.
3. `rules.py` + `fusion.py` + `policy.py` as in § 5. Pure functions with unit tests (score combination, the adjacent-window bonus, canary → CRITICAL, MEDIUM → resume when the risk drops).
4. Load `ml.scorer.Scorer` (stub, then the real model) and handle a missing model with `ml_score = 0` and a warning in the timeline.
5. Queue the Actions, track their status, and push TimelineEvents for every step.

**C3. Dashboard (days 4-5)**
`dashboard/app.py` (Streamlit, auto-refresh every 2 s), with 4 pages:
- **Overview:** hosts and their state (OK / contained / isolated), risk over time per host, open alerts.
- **Alerts:** a table with level, reasons, target process and status. Each alert has **Confirm**, **False positive** and **Release isolation** buttons.
- **Attack timeline:** for the selected alert, an ordered list of events and a chart: first suspicious burst → rules fired → alert → each action → verdict. Show the time to detect and the time to contain.
- **Evidence:** the evidence folder content (process.json, hash, files touched).

## 7. Week schedule and integration points

| Day | A | B | C | 🔗 Integration point (everyone, end of day) |
|---|---|---|---|---|
| **1** | safety.py + Linux suspend/kill; stub Scorer | simulator + benign.py; start collector_fs | API stub, Zeek + Samba running | **IP1:** `common/schemas.py`, `config.yaml`, contract examples and the API stub frozen and merged. Each member reviews the schemas they produce or consume |
| **2** | quarantine.py, isolate (Linux); start baseline recording | collector_proc, canaries, features.py v1 | net_features.py; store.py | **IP2:** the agent posts real HostFeatures to the stub, the netsensor posts real NetFeatures, and A records a baseline with B's features.py |
| **3** | executor.py; baseline done; first IForest + meta.json | agent main loop + poll loop calling the executor | rules, fusion, policy; real scorer loaded | **IP3:** detection works end to end on a `fast` attack: alert in the DB, ML score present |
| **4** | Windows actions; calibrate thresholds | fast path, retry queue, systemd service | action queue + timeline; dashboard v1 | **IP4:** **automatic response works end to end**: simulator → alert → suspend/kill/quarantine → result → timeline in the dashboard |
| **5** | eval scenarios + run_eval.py | fix bugs from the tests; Windows agent install | dashboard pages finished; tune rules with A | **IP5:** run all the scenarios. No HIGH on benign runs, every attack contained |
| **6** | results tables; CLEAR stretch if time allows | optional Windows VM test | isolation + release in the dashboard; demo script | Freeze the code (tag `v1.0`) and record the demo |
| **7** | report: ML + evaluation | report: host agent + lab | report: architecture, network, engine, dashboard | Slides, a 3-min video, a README to reproduce the results |

**Team rules that prevent collisions:**
- One branch per member (`a/...`, `b/...`, `c/...`), and merge to `main` only through a PR reviewed by one other member.
- `common/` and `config.yaml` change only by a PR approved by **both** others.
- CI (GitHub Actions) runs `pytest tests/unit tests/contract` on every PR.
- A 15-minute stand-up every morning: what changed in a contract, and what is blocked.

## 8. Limits to state in the report

- The tests use our own simulator, so the scores are optimistic. The ML is trained on normal activity only, which avoids learning the simulator but can raise false positives on unusual benign activity.
- Attribution of file events to a process is heuristic (psutil write deltas). A kernel-level source (fanotify/eBPF on Linux, a minifilter or ETW on Windows) would be exact: that's future work.
- Entropy is fooled by already-compressed files, and partial or slow encryption needs the slower rules.
- Network detection only covers SMB shares and DNS. Encrypted C2 traffic and data exfiltration are out of scope.
- Isolation keeps a channel open to the engine. A real deployment would need a hardened, authenticated channel (mTLS).

## 9. Resources

- MITRE ATT&CK [T1486](https://attack.mitre.org/techniques/T1486) (Data Encrypted for Impact), T1490 (Inhibit System Recovery) · CISA [#StopRansomware](https://www.cisa.gov/stopransomware)
- [watchdog](https://python-watchdog.readthedocs.io/) · [psutil](https://psutil.readthedocs.io/) · [FastAPI](https://fastapi.tiangolo.com/) · [Streamlit](https://docs.streamlit.io/) · [scikit-learn IsolationForest](https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html)
- [Zeek docs](https://docs.zeek.org/) (SMB and DNS logs, `zeek/zeek` Docker image) · nftables wiki · `netsh advfirewall` docs
- CLEAR (NeurIPS 2025) dataset: [Kaggle](https://www.kaggle.com/datasets/johndoenvme/clear-command-level-annotated-ransomware), [code](https://github.com/ravensorioles/rwdetection)
- Related work for the report: MLRan (2025, [arXiv](https://arxiv.org/abs/2505.18613)), SILRAD (2025, [arXiv](https://arxiv.org/abs/2501.01089))
