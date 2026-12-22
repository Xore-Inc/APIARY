#!/usr/bin/env bash
# canary-benchmark-timer.sh: the scheduled canarytoken benchmark (APIARY#4522).
# Runs `canary-benchmark.py matrix` over the cells file through short-lived
# forwards to the homeserver's backend: the regular instance (8081) for the
# canarytokens, the mounted one (8082) for uploads and the workbench. Uses the
# dev credential pair (0600 files, see canary-benchmark.py). Every token is a self-test token and is retired, every
# run archived. One JSON line per cell goes to
# ~/.local/state/apiary/canary-benchmark/<UTC stamp>.jsonl; exit 1 on a FAIL.
#   CANARY_BENCH_SSH    ssh alias of the homeserver (default homeserver)
#   CANARY_BENCH_CELLS  cells file (default: canary-benchmark.cells beside this script)
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
host="${CANARY_BENCH_SSH:-homeserver}"
cells="${CANARY_BENCH_CELLS:-$here/canary-benchmark.cells}"
state="${XDG_STATE_HOME:-$HOME/.local/state}/apiary/canary-benchmark"
mkdir -p "$state"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"

# The backend runs as the swarm tasks backend-api_api and backend-api_mounted
# (#5003). Their overlay addresses are not routable from the host, so each
# local port is served by task-forward.py: one `docker exec` per connection,
# over one shared ssh connection, into the loopback of the task running then.
# A run takes about an hour, so a backend deploy may replace the task meanwhile.
ports="$(mktemp -d)"
forwards=()
stop_forwards() {
  ((${#forwards[@]} == 0)) || kill "${forwards[@]}" 2>/dev/null || true
  rm -rf "$ports"
}
trap stop_forwards EXIT
forward() { # forward NAME SWARM_SERVICE PORT: writes the local port to $ports/NAME
  local task
  task=$(ssh -o BatchMode=yes "$host" "docker ps --filter label=com.docker.swarm.service.name=$2 --filter status=running --format '{{.Names}}'")
  [[ $(grep -c . <<<"$task") == 1 ]] || {
    echo "expected exactly one running task of $2 on $host, found: ${task:-none}" >&2
    exit 1
  }
  python3 -I "$here/task-forward.py" "$host" "$2" "$3" >"$ports/$1" &
  forwards+=("$!")
  for _ in $(seq 1 50); do
    [[ -s $ports/$1 ]] && return 0
    sleep 0.2
  done
  echo "no forward to $2:$3" >&2
  exit 1
}
forward api backend-api_api 8081
forward mounted backend-api_mounted 8082
# The unit stops with KillMode=mixed: only this shell gets the SIGTERM. It hands it on to
# the benchmark, which retires the current cell's token and archives its run through the
# forwards, and those go only after that (the EXIT trap).
CANARY_BENCH_BACKEND_URL="http://127.0.0.1:$(<"$ports/api")" \
  CANARY_BENCH_MOUNTED_URL="http://127.0.0.1:$(<"$ports/mounted")" \
  python3 -I "$here/canary-benchmark.py" matrix "$cells" --out "$state/carriers" > >(tee "$state/$stamp.jsonl") &
bench=$!
trap 'kill -TERM $bench 2>/dev/null; wait $bench' TERM
wait $bench
