#!/usr/bin/env bash
# registry-mirror-watch.sh (#4497): find and heal a CI registry mirror that answers an
# uncached blob with HTTP 200 and an empty body.
#
# What was seen (2026-12-11, both CI executors, registry 3.1.2): a Docker Hub layer
# (the python:3.15-slim Debian base) answered "200 <Content-Length> 0 bytes" within 1 ms
# for every request, with no error in the registry log and no blob on disk, while Hub
# served it in full. A restart of ci-registry-mirror.service healed it. buildkit does not
# fall back to Hub on that failure ("short read: expected N bytes but got 0") and its
# message does not name the mirror, so two Containers runs went red on a cache problem.
#
# The registry's own access log shows it: a GET of a blob with status 200 and 0 bytes.
# A real blob is never empty except the empty-layer digest, so any other hit is the
# fault. This script reads the last few minutes of that log, fetches each such blob
# through the mirror once more, and restarts the unit when the answer is still shorter
# than its Content-Length. A restart keeps the disk cache; it drops only the registry's
# in-memory state, which is where the fault lives. Restarts are spaced by MIN_GAP so a
# mirror that is broken for another reason is not restarted in a loop.
#
# Usage: registry-mirror-watch.sh [--check-only]
#   --check-only   report and exit 1 on a fault, never restart
# Environment (defaults suit install-registry-mirror.sh):
#   MIRROR_UNIT, MIRROR_ADDR, WATCH_WINDOW, WATCH_MIN_GAP_SECS, WATCH_STATE
#   MIRROR_LABEL   the mirror is a swarm task (swarm/stacks/ci-mirror-*, #3587): read the
#                  log of the container with this label, and heal by stopping it, since
#                  swarm then starts a fresh task. Overrides MIRROR_UNIT.
set -euo pipefail

unit=${MIRROR_UNIT:-ci-registry-mirror.service}
label=${MIRROR_LABEL:-}
addr=${MIRROR_ADDR:-172.16.0.1:5555}
window=${WATCH_WINDOW:-7 minutes}
min_gap=${WATCH_MIN_GAP_SECS:-900}
state=${WATCH_STATE:-/run/ci-registry-mirror-watch.last-restart}
empty_layer=sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
check_only=0
[[ ${1:-} == --check-only ]] && check_only=1

log() { echo "registry-mirror-watch: $*"; }

task=''
if [[ -n $label ]]; then
  task=$(docker ps -q --filter "label=$label" | head -1)
  if [[ -z $task ]]; then
    log "no running container with label $label"
    exit 0
  fi
fi

access_log() {
  if [[ -n $task ]]; then
    # "7 minutes" -> 420s: docker logs takes a Go duration.
    docker logs --since "$(($(date +%s) - $(date -d "-$window" +%s)))s" "$task" 2>&1
  else
    journalctl -u "$unit" --since "-$window" -o cat --no-pager 2>/dev/null
  fi
}

# "GET /v2/<repo>/blobs/sha256:<hex> HTTP/1.1" 200 0 -- the access-log shape of the fault.
suspects=$(
  access_log |
    grep -E '"GET /v2/[^ ]+/blobs/sha256:[0-9a-f]{64} HTTP/[0-9.]+" 200 0 ' |
    grep -oE '/v2/[^ ]+/blobs/sha256:[0-9a-f]{64}' |
    sort -u | head -5 || true
)
[[ -n $suspects ]] || exit 0

hdr=$(mktemp)
trap 'rm -f "$hdr"' EXIT
bad=()
while IFS= read -r path; do
  [[ -n $path ]] || continue
  digest=${path##*/}
  [[ $digest != "$empty_layer" ]] || continue
  got=$(curl -sS -m 120 -o /dev/null -D "$hdr" -w '%{size_download}' "http://$addr$path" 2>/dev/null || echo 0)
  declared=$(tr -d '\r' <"$hdr" | awk 'tolower($1) == "content-length:" {print $2; exit}')
  if [[ ${declared:-0} -gt 0 && ${got:-0} -lt ${declared:-0} ]]; then
    log "short blob through the mirror: $path declared $declared bytes, got $got"
    bad+=("$path")
  fi
done <<<"$suspects"

((${#bad[@]})) || exit 0
((check_only)) && exit 1

now=$(date +%s)
last=$(cat "$state" 2>/dev/null || echo 0)
if ((now - last < min_gap)); then
  log "fault seen again, but the mirror was restarted $((now - last)) s ago (gap $min_gap s); not restarting"
  exit 1
fi
log "restarting ${task:-$unit} (the registry's in-memory state is what keeps serving the empty body)"
if [[ -n $task ]]; then
  docker stop "$task" >/dev/null
else
  systemctl restart "$unit"
fi
echo "$now" >"$state"
exit 1
