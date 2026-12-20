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
# Since #4806 pcap-sync runs as the swarm service elk_pcap-sync. Swarm itself
# replaces a stopped or unhealthy task, so the watchdog only forces a new task
# for the wedged case. The Compose container hp-pcap-sync is then the stopped
# rollback copy and is never started or restarted here: a second copier next
# to the stack's makes Arkime import every pcap twice (each `cp` to the final
# name fires IN_CLOSE_WRITE again). That is what happened on 2026-12-20, when
# this script still started hp-pcap-sync because it was "exited" (#4918).
#
# Without the swarm service (a host before the cutover, or after a rollback
# to Compose) the old behaviour applies to hp-pcap-sync: start it when it is
# not running and the source answers, restart it when wedged.
#
# It never recreates anything (that is Arcane's / stackctl's job).
set -uo pipefail

service=${PCAP_SYNC_SERVICE:-elk_pcap-sync}
name=${PCAP_SYNC_CONTAINER:-hp-pcap-sync}
src=${PCAP_SRC:-/opt/stacks/apiary/logs/suricata/pcap}
dst=${PCAP_DST:-/opt/stacks/apiary/logs/arkime-raw}
stall_min=${PCAP_STALL_MIN:-30}

log() { echo "pcap-sync-watchdog: $*"; }

if docker service inspect "$service" >/dev/null 2>&1; then
  mode=service
  target=$service
else
  mode=container
  target=$name
  state=$(docker inspect -f '{{.State.Status}}' "$name" 2>/dev/null) || {
    log "neither service $service nor container $name exists; nothing to do (deploy the elk stack)"
    exit 0
  }
fi

if ! timeout 10 stat -c %Y "$src" >/dev/null 2>&1; then
  log "source $src not answering (sshfs/VPS); $target left alone"
  exit 0
fi

newest() { # newest mtime (epoch) of a regular file in $1, empty if none
  timeout 60 find "$1" -maxdepth 1 -type f -printf '%T@\n' 2>/dev/null | sort -n | tail -1 | cut -d. -f1
}

if [ "$mode" = container ] && [ "$state" != running ]; then
  log "$name is $state with a reachable source: starting it"
  docker start "$name" >/dev/null && log "started" || {
    log "start failed"
    exit 1
  }
  exit 0
fi

now=$(date +%s)
s=$(newest "$src")
d=$(newest "$dst")
if [ -n "$s" ] && [ $((now - s)) -lt $((stall_min * 60)) ] && { [ -z "$d" ] || [ $((now - d)) -ge $((stall_min * 60)) ]; }; then
  log "VPS side fresh ($(((now - s) / 60)) min) but arkime-raw stale (${d:+$(((now - d) / 60)) min}): restarting $target"
  if [ "$mode" = service ]; then
    docker service update --force --detach --quiet "$service" >/dev/null && log "new task requested" || {
      log "service update failed"
      exit 1
    }
  else
    docker restart -t 30 "$name" >/dev/null && log "restarted" || {
      log "restart failed"
      exit 1
    }
  fi
  exit 0
fi
log "$target running; source $(((now - ${s:-now}) / 60)) min, arkime-raw $(((now - ${d:-now}) / 60)) min"
