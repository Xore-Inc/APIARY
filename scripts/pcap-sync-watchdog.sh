#!/usr/bin/env bash
# pcap-sync watchdog (#4353), every 5 minutes from apiary-pcap-sync-watchdog.timer.
#
# pcap-sync reads the VPS's Suricata pcaps over sshfs and copies each closed
# file into arkime-raw, where arkime-capture imports it. On 2026-12-04 the
# Compose container exited 137 during a VPS outage and stayed down for almost
# two hours. This watchdog closes the gaps Docker leaves:
#
#   - the newest pcap on the VPS side is fresh while arkime-raw has had
#     nothing new for 30 minutes: restart pcap-sync (a wedged loop);
#   - source unreachable: leave it (starting into a hung mount is what killed
#     it); the hourly pcap-flow watch alarms if this lasts.
#
# pcap-sync is the swarm service elk_pcap-sync (#4806). Swarm itself replaces a
# stopped or unhealthy task, so the watchdog only forces a new task for the
# wedged case. There must never be a second copier: Arkime then imports every
# pcap twice (each `cp` to the final name fires IN_CLOSE_WRITE again), as on
# 2026-12-20 (#4918).
#
# It never recreates anything else (that is Arcane's / stackctl's job).
set -uo pipefail

service=${PCAP_SYNC_SERVICE:-elk_pcap-sync}
src=${PCAP_SRC:-/opt/stacks/apiary/logs/suricata/pcap}
dst=${PCAP_DST:-/opt/stacks/apiary/logs/arkime-raw}
stall_min=${PCAP_STALL_MIN:-30}

log() { echo "pcap-sync-watchdog: $*"; }

docker service inspect "$service" >/dev/null 2>&1 || {
  log "service $service does not exist on this swarm; nothing to do (deploy the elk stack)"
  exit 0
}

if ! timeout 10 stat -c %Y "$src" >/dev/null 2>&1; then
  log "source $src not answering (sshfs/VPS); $service left alone"
  exit 0
fi

newest() { # newest mtime (epoch) of a regular file in $1, empty if none
  timeout 60 find "$1" -maxdepth 1 -type f -printf '%T@\n' 2>/dev/null | sort -n | tail -1 | cut -d. -f1
}

now=$(date +%s)
s=$(newest "$src")
d=$(newest "$dst")
if [ -n "$s" ] && [ $((now - s)) -lt $((stall_min * 60)) ] && { [ -z "$d" ] || [ $((now - d)) -ge $((stall_min * 60)) ]; }; then
  log "VPS side fresh ($(((now - s) / 60)) min) but arkime-raw stale (${d:+$(((now - d) / 60)) min}): restarting $service"
  docker service update --force --detach --quiet "$service" >/dev/null && log "new task requested" || {
    log "service update failed"
    exit 1
  }
  exit 0
fi
log "$service running; source $(((now - ${s:-now}) / 60)) min, arkime-raw $(((now - ${d:-now}) / 60)) min"
