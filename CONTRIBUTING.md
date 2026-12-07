# Working together

## Branches and pull requests
- One branch family per member: `a/<topic>`, `b/<topic>`, `c/<topic>` (for example `b/collector-fs`).
- Never push to `main`. Open a pull request; **one other member reviews** before merge.
- Keep PRs small (a day of work at most). Merge early so integration problems show up early.
- CI runs `pytest tests/unit tests/contract` on every PR. A red PR is not merged.

## Shared files
- `common/` and `config.yaml` change **only by a PR approved by both other members**.
- A schema change must update, in the same PR: `common/schemas.py`, the matching file in
  `contracts/examples/`, and `docs/CONTRACTS.md`.

## Contracts in practice
- **Producer:** your tests validate your output with the model from `common/schemas.py`.
- **Consumer:** your tests load the example from `contracts/examples/`.
- Process identity is `(host_id, pid, create_time)`. Never act on a PID alone.
- All timestamps are UTC epoch floats; windows are 10 s aligned on multiples of 10 (`common/timeutil.py`).

## Never commit
Secrets (use `RG_TOKEN`), recorded data (`data/`), pcaps, Zeek logs, SQLite files, quarantine
folders, `testlab/`. They are in `.gitignore`; keep it that way.

## Daily stand-up (15 minutes)
What changed in a contract, what is blocked, what each person will merge today.

## Commit messages
Short imperative line, area prefix: `agent: add canary placement`, `engine: implement fusion`.
