#!/usr/bin/env bash
# canary-benchmark-timer.sh: the scheduled canarytoken benchmark (APIARY#4522).
# Runs `canary-benchmark.py matrix` over the cells file through short-lived ssh
# tunnels to the homeserver's backend: the regular instance (8081) for the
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

# The backend binds its honeynet address (LISTEN_ADDR), the mounted side its container address.
api_ip=$(ssh -o BatchMode=yes "$host" "docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' hp-apiary-backend" | sed -n 's/^LISTEN_ADDR=\(.*\):8081$/\1/p')
up_ip=$(ssh -o BatchMode=yes "$host" "docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}} {{end}}' hp-apiary-backend-mounted" | awk '{print $1}')
[[ $api_ip && $up_ip ]] || {
  echo "backend addresses not found on $host" >&2
  exit 1
}
ssh -o BatchMode=yes -o ExitOnForwardFailure=yes -N -L "127.0.0.1:18181:$api_ip:8081" -L "127.0.0.1:18182:$up_ip:8082" "$host" &
tunnel=$!
trap 'kill $tunnel 2>/dev/null' EXIT
for _ in $(seq 1 50); do
  (exec 3<>/dev/tcp/127.0.0.1/18182) 2>/dev/null && break
  sleep 0.2
done
# The unit stops with KillMode=mixed: only this shell gets the SIGTERM. It hands it on to
# the benchmark, which retires the current cell's token and archives its run through the
# tunnel, and the tunnel goes only after that (the EXIT trap).
CANARY_BENCH_BACKEND_URL=http://127.0.0.1:18181 CANARY_BENCH_MOUNTED_URL=http://127.0.0.1:18182 \
  python3 -I "$here/canary-benchmark.py" matrix "$cells" --out "$state/carriers" > >(tee "$state/$stamp.jsonl") &
bench=$!
trap 'kill -TERM $bench 2>/dev/null; wait $bench' TERM
wait $bench
