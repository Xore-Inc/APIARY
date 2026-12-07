#!/usr/bin/env bash
# pcap-sync watchdog (#4353), every 5 minutes from apiary-pcap-sync-watchdog.timer.
#
# hp-pcap-sync (honeypot-elk) reads the VPS's Suricata pcaps over sshfs. On
# 2026-12-04 it exited 137 during a VPS outage and stayed down for almost two
# hours: a container stopped through the API (autoheal's restart, a timed-out
# health kill) counts as stopped for Docker's restart policy, `always`
# included, until dockerd itself restarts. This watchdog closes that gap:
#
#   - not running (exited / created / dead) and the sshfs source answers
#     within 10 s: `docker start` it;
#   - running, but the newest pcap on the VPS side is fresh while arkime-raw
#     has had nothing new for 30 minutes: restart it (a wedged loop);
#   - source unreachable: leave it (starting into a hung mount is what killed
#     it); the hourly pcap-flow watch alarms if this lasts.
#
# It never recreates the container (that is Arcane's job) and only touches
# hp-pcap-sync.
set -uo pipefail

name=hp-pcap-sync
src=/opt/stacks/apiary/logs/suricata/pcap
dst=/opt/stacks/apiary/logs/arkime-raw
stall_min=${PCAP_STALL_MIN:-30}

log() { echo "pcap-sync-watchdog: $*"; }

state=$(docker inspect -f '{{.State.Status}}' "$name" 2>/dev/null) || {
  log "$name does not exist; nothing to do (deploy honeypot-elk)"; exit 0
}
if ! timeout 10 stat -c %Y "$src" >/dev/null 2>&1; then
  log "source $src not answering (sshfs/VPS); $name is $state, left alone"
  exit 0
fi

newest() { # newest mtime (epoch) of a regular file in $1, empty if none
  timeout 60 find "$1" -maxdepth 1 -type f -printf '%T@\n' 2>/dev/null | sort -n | tail -1 | cut -d. -f1
}

if [ "$state" != running ]; then
  log "$name is $state with a reachable source: starting it"
  docker start "$name" >/dev/null && log "started" || {
    log "start failed"; exit 1
  }
  exit 0
fi

now=$(date +%s)
s=$(newest "$src")
d=$(newest "$dst")
if [ -n "$s" ] && [ $((now - s)) -lt $((stall_min * 60)) ] && { [ -z "$d" ] || [ $((now - d)) -ge $((stall_min * 60)) ]; }; then
  log "VPS side fresh ($(((now - s) / 60)) min) but arkime-raw stale (${d:+$(((now - d) / 60)) min}): restarting $name"
  docker restart -t 30 "$name" >/dev/null && log "restarted" || {
    log "restart failed"; exit 1
  }
  exit 0
fi
log "$name running; source $(((now - ${s:-now}) / 60)) min, arkime-raw $(((now - ${d:-now}) / 60)) min"
