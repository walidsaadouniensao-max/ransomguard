# RansomGuard

Hybrid ransomware detection and automated response, built in one week by a team of 3.
An agent on an Ubuntu VM watches files and processes, a Zeek sensor on the server watches
SMB traffic, and an engine scores every 10 s window with rules plus an anomaly model
(Isolation Forest trained on normal activity only). The response follows the risk: suspend at
medium, then kill and quarantine at high, and network isolation at critical (off by default).
A dashboard shows the timeline and lets an analyst confirm or reverse the actions.

Full plan: [docs/PLAN.md](docs/PLAN.md) · Architecture: [docs/ransomguard-architecture.png](docs/ransomguard-architecture.png) · Contracts: [docs/CONTRACTS.md](docs/CONTRACTS.md)

## Safety rules (non-negotiable)

- No real malware. The simulator only touches its own test folder.
- The agent runs as root. **Test in the VM**, never on your personal laptop with isolation enabled.
- Quarantine means move and lock, never delete.

## Run the lab

The whole server side (Samba share, Zeek, sensor, engine, dashboard) starts with one command on
the PC, and the agent runs as a service in the VM: see [deploy/lab/README.md](deploy/lab/README.md).

## Develop

```bash
make install                  # creates .venv and installs requirements-dev.txt
source .venv/bin/activate
make test                     # unit + contract tests (the same ones CI runs)
make engine                   # real engine API on 127.0.0.1:8000
make dashboard                # Streamlit on port 8501 (needs the engine running)
```

The real engine is `engine.api`; the integration stub remains available separately with
`python3 -m uvicorn engine.stub_api:app --port 8000`. The API token comes from
`config.yaml` (`engine.token`) or the `RG_TOKEN` environment variable. For a local secret,
set `RG_TOKEN` in the shell rather than putting a real token in a committed config file.
The dashboard listens on `127.0.0.1:8501` only: it has no login and its buttons release
containment, so open it on the machine that runs it. Its pages (Overview, Alerts, Timeline,
Evidence) are described in `docs/ENGINE.md`.

## Layout and owners

| Folder | Owner | Content |
|---|---|---|
| `common/` | all | `schemas.py` (all contracts), `config.py`, `timeutil.py`. **Frozen on day 1** |
| `contracts/examples/` | all | One valid JSON example per schema |
| `config.yaml` | all | Windows, thresholds, URLs, token, paths, allowlists |
| `agent/` | B | File and process collectors, canaries, `features.py`, client, main loop |
| `simulator/` | B | `ransim.py` (starter included), `benign.py` |
| `deploy/` | B | systemd service for the agent, `lab/` (share, Zeek, sensor, engine and dashboard in Docker), Windows install script |
| `response/` | A | safety checks, suspend/kill, quarantine, isolation, executor |
| `ml/` | A | baseline recording, Isolation Forest training, `scorer.py`, `model/` |
| `eval/` | A | scenarios, `run_eval.py`, `eval-lab.sh` (whole evaluation from the VM) |
| `netsensor/` | C | reads Zeek's SMB and DNS logs, `net_features.py` |
| `engine/` | C | API, rules, fusion, policy, SQLite store |
| `dashboard/` | C | Streamlit app |
| `tests/` | all | `unit/`, `contract/`, `e2e/` |

## Team rules

See [CONTRIBUTING.md](CONTRIBUTING.md).
