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
#   - only recordings count (the rule the copier uses, pcap-recording.ere); a
#     folder that cannot be listed is not an empty one, and restarts nothing;
#   - source unreachable: leave it (starting into a hung mount is what killed
#     it); the hourly pcap-flow watch alarms if this lasts.
#
# pcap-sync is the swarm service elk_pcap-sync (#4806). Swarm itself replaces a
# stopped or unhealthy task, so the watchdog only forces a new task for the
# wedged case. There must never be a second copier: on 2026-12-20 two of them
# made Arkime import every pcap twice (#4918), and each would now remove the
# other's half-written .part files.
#
# It never recreates anything else (that is Arcane's / stackctl's job).
set -uo pipefail

service=${PCAP_SYNC_SERVICE:-elk_pcap-sync}
src=${PCAP_SRC:-/opt/stacks/apiary/logs/suricata/pcap}
dst=${PCAP_DST:-/opt/stacks/apiary/logs/arkime-raw}
stall_min=${PCAP_STALL_MIN:-30}

log() { echo "pcap-sync-watchdog: $*"; }

# Installed beside this script; in the checkout it is the elk stack's config.
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
rule_file="$here/apiary-pcap-recording.ere"
[ -e "$rule_file" ] || rule_file="$here/../swarm/stacks/elk/configs/pcap-recording.ere"

docker service inspect "$service" >/dev/null 2>&1 || {
  log "service $service does not exist on this swarm; nothing to do (deploy the elk stack)"
  exit 0
}

rule=$(cat "$rule_file" 2>/dev/null)
[ -n "$rule" ] || {
  log "no rule file for recordings ($rule_file); re-run scripts/install-pcap-sync-watchdog.sh"
  exit 1
}

if ! timeout 10 stat -c %Y "$src" >/dev/null 2>&1; then
  log "source $src not answering (sshfs/VPS); $service left alone"
  exit 0
fi

# Newest mtime (epoch) of a recording in $1, empty if there is none. Status 1
# if the folder cannot be listed completely.
newest() {
  local listing mtime name best=""
  listing=$(timeout 60 find "$1" -maxdepth 1 -ignore_readdir_race -type f -printf '%T@\t%f\n' 2>/dev/null) || return 1
  while IFS=$'\t' read -r mtime name; do
    [[ $name =~ $rule ]] || continue
    mtime=${mtime%.*}
    if [ -z "$best" ] || [ "$mtime" -gt "$best" ]; then best=$mtime; fi
  done <<<"$listing"
  printf '%s' "$best"
}

age() { # age <mtime|empty>
  if [ -n "$1" ]; then echo "$(((now - $1) / 60)) min"; else echo "no recording"; fi
}

if ! d=$(newest "$dst"); then
  log "arkime-raw $dst cannot be read; $service left alone"
  exit 1
fi
if ! s=$(newest "$src"); then
  log "source $src cannot be read; $service left alone"
  exit 0
fi
now=$(date +%s)
if [ -n "$s" ] && [ $((now - s)) -lt $((stall_min * 60)) ] && { [ -z "$d" ] || [ $((now - d)) -ge $((stall_min * 60)) ]; }; then
  log "VPS side fresh ($(age "$s")) but arkime-raw stale ($(age "$d")): restarting $service"
  docker service update --force --detach --quiet "$service" >/dev/null && log "new task requested" || {
    log "service update failed"
    exit 1
  }
  exit 0
fi
log "$service running; source $(age "$s"), arkime-raw $(age "$d")"
