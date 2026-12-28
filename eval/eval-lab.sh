#!/usr/bin/env bash
# Runs the RansomGuard evaluation in the victim VM, one scenario at a time, without VM snapshots.
#   bash eval/eval-lab.sh            all scenarios, 3 runs each
#   bash eval/eval-lab.sh fast smb   only these
# Another engine address: ENGINE=http://1.2.3.4:8000 bash eval/eval-lab.sh
# Each run is saved at once in ~/eval, so an interruption loses one run at most: start it again
# and it continues. The agent is stopped while the lab files are restored: otherwise it sees the
# decryption as an attack and kills it.
set -u
ENGINE=${ENGINE:-http://192.168.68.1:8000}
RUNS=${RUNS:-3}
OUT=${OUT:-$HOME/eval}
LOCAL=/home/victim/testlab
SHARE=/mnt/share/testlab
[ $# -gt 0 ] && LIST="$*" || LIST="office compress backup fast slow intermittent smb"

cd /opt/ransomguard && source .venv/bin/activate || exit 1
export RG_TOKEN="$(sudo sed -n 's/^RG_TOKEN=//p' /etc/ransomguard/agent.env | tr -d "\"'\r")"
[ -n "$RG_TOKEN" ] || { echo "RG_TOKEN not found in /etc/ransomguard/agent.env"; exit 1; }
code=$(python - "$ENGINE" <<'PY'
import os, sys, requests
try:
    print(requests.get(sys.argv[1] + "/v1/alerts", headers={"X-RG-Token": os.environ["RG_TOKEN"]}, timeout=5).status_code)
except requests.RequestException:
    print("no connection")
PY
)
[ "$code" = 200 ] || { echo "The engine at $ENGINE answered: $code (401 = wrong token)"; exit 1; }
mountpoint -q /mnt/share || { echo "/mnt/share is not mounted: sudo mount /mnt/share"; exit 1; }
mkdir -p "$OUT"
trap 'sudo systemctl start ransomguard-agent' EXIT

restore() {            # put the lab files back while the agent is stopped
  sudo systemctl stop ransomguard-agent
  for root in "$LOCAL" "$SHARE"; do
    python simulator/ransim.py --root "$root" --generate-only
    python simulator/ransim.py --root "$root" --decrypt
  done
  sudo systemctl start ransomguard-agent
  sleep 35             # canaries in place, and no window shared with the previous run
}

for s in $LIST; do
  for i in $(seq 1 "$RUNS"); do
    f="$OUT/$s-$i.json"
    [ -s "$f" ] && { echo "== $s $i already done"; continue; }
    echo "== $s run $i/$RUNS"
    restore
    python -m eval.run_eval run --only "$s" --runs 1 --reset none --engine-url "$ENGINE" --out "$f" >"$f.log" 2>&1 \
      || { tail -5 "$f.log"; echo "Stopped. Start the script again to continue."; exit 1; }
  done
done
restore
python - "$OUT" <<'PY'
import json, pathlib, sys
out = pathlib.Path(sys.argv[1])
runs = [r for f in sorted(out.glob("*-[0-9]*.json")) for r in json.loads(f.read_text())["runs"]]
runs.sort(key=lambda r: r["t0"])
(out / "all.json").write_text(json.dumps({"runs": runs}, indent=2))
PY
echo; echo "=== ALL RUNS ==="
python -m eval.run_eval report "$OUT/all.json"
tar czf /mnt/share/eval-results.tar.gz -C "$OUT" . && echo "Finished. Results: /mnt/share/eval-results.tar.gz"
