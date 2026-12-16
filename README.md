# RansomGuard

Hybrid ransomware detection and automated response, built in one week by a team of 3.
An agent on an Ubuntu VM watches files and processes, a Zeek sensor on the server watches
SMB traffic, and an engine scores every 10 s window with rules plus an anomaly model
(Isolation Forest trained on normal activity only). On a high score it suspends, kills,
quarantines, and isolates, and a dashboard shows the timeline and lets an analyst
confirm or reverse the actions.

Full plan: [docs/PLAN.md](docs/PLAN.md) · Architecture: [docs/ransomguard-architecture.png](docs/ransomguard-architecture.png) · Contracts: [docs/CONTRACTS.md](docs/CONTRACTS.md)

## Safety rules (non-negotiable)

- No real malware. The simulator only touches its own test folder.
- The agent runs as root. **Test in the VM**, never on your personal laptop with isolation enabled.
- Quarantine means move and lock, never delete.

## Quick start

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
The dashboard listens on `0.0.0.0:8501` so other devices on the LAN can reach it at
`http://<this-computer-LAN-IP>:8501`; allow that port only on a trusted network. The engine
remains bound to `127.0.0.1:8000` and is accessed by the dashboard locally.

## Layout and owners

| Folder | Owner | Content |
|---|---|---|
| `common/` | all | `schemas.py` (all contracts), `config.py`, `timeutil.py`. **Frozen on day 1** |
| `contracts/examples/` | all | One valid JSON example per schema |
| `config.yaml` | all | Windows, thresholds, URLs, token, paths, allowlists |
| `agent/` | B | File and process collectors, canaries, `features.py`, client, main loop |
| `simulator/` | B | `ransim.py` (starter included), `benign.py` |
| `deploy/` | B | systemd service for the agent |
| `response/` | A | safety checks, suspend/kill, quarantine, isolation, executor |
| `ml/` | A | baseline recording, Isolation Forest training, `scorer.py`, `model/` |
| `eval/` | A | scenarios, `run_eval.py`, report tables |
| `netsensor/` | C | Zeek in Docker, `net_features.py` |
| `engine/` | C | API, rules, fusion, policy, SQLite store |
| `dashboard/` | C | Streamlit app |
| `tests/` | all | `unit/`, `contract/`, `e2e/` |

Files that are still `raise NotImplementedError` are placeholders with their owner and
the function signature the others will call. Replace the body, keep the signature.

## Day 1 checklist (integration point IP1)

- [ ] Create the GitHub repo (private), push this scaffold to `main`, add the two teammates
- [ ] Turn on branch protection for `main`: pull request required, 1 approval, CI must pass
- [ ] Fill the real usernames in `.github/CODEOWNERS` and uncomment it
- [ ] Everyone reads `common/schemas.py` and `docs/CONTRACTS.md`; changes now, not later
- [ ] Set the real VM IP in `config.yaml` (`hosts:` and `agent.host_id`) and the watch dirs
- [ ] C: Zeek and Samba running on the server (`netsensor/docker-compose.yml`)
- [ ] B: Ubuntu 24.04 VM created, host-only network, **snapshot taken**
- [ ] A: `response/safety.py` and a stub scorer in place (the stub is already in `ml/scorer.py`)

## Team rules

See [CONTRIBUTING.md](CONTRIBUTING.md).
