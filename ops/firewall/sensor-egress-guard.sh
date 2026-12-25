#!/bin/sh
# sensor-egress-guard.sh: cut a sensor's way out, one switch per sensor (#5411).
#
# A switch set to true means: the sensor still answers, and nothing its
# containers start leaves them through their default route. That covers the
# internet, the other hosts and this host's own addresses, and the name lookups
# the container's resolver sends from there. Replies of connections that came in
# pass, and so do the sensor's own overlay networks (its relay, its store).
# Logs go to host folders and are not touched. With false nothing is changed.
#
# The rule sits inside the network namespace of each task, so it needs no
# address and goes away with the task. `watch` sets it again when a task starts
# and checks every RECONCILE_INTERVAL seconds. Until it has run, a fresh task
# has its way out; while the watcher is down, new tasks keep it, and the unit's
# alarm says so. Stopping the watcher leaves set rules in place.
#
# Usage (root): sensor-egress-guard.sh apply CONF | watch CONF | status CONF | rollback
# CONF rows: `NAME=true` or `NAME=false`, '#' comments; a missing switch is false.
# status exits 1 when a sensor switched to true is not closed, or has a service
# with no task here.
set -eu
chain=APIARY-EGRESS
interval=${RECONCILE_INTERVAL:-60}
proc=${PROC_DIR:-/proc}
switches='COWRIE_AIR_GAPPED DIONAEA_AIR_GAPPED TANNER_AIR_GAPPED'

usage() {
  echo 'usage: sensor-egress-guard.sh apply CONF|watch CONF|status CONF|rollback' >&2; exit 2
}

# The swarm services that make up each sensor.
services_of() {
  case $1 in
    COWRIE_AIR_GAPPED) echo 'sensor-cowrie_cowrie' ;;
    DIONAEA_AIR_GAPPED) echo 'sensor-dionaea_dionaea sensor-dionaea_tftp-relay' ;;
    TANNER_AIR_GAPPED) echo 'sensor-snare_snare tanner_tanner tanner_tanner_api tanner_tanner_web' ;;
  esac
}

# Sets on_<switch>. Anything it does not understand stops it: a switch that is
# silently ignored is the thing this script exists to end.
load() {
  [ -r "$1" ] || {
    echo "sensor-egress: $1 is not readable" >&2; return 2
  }
  for name in $switches; do eval "on_$name=false"; done
  while IFS= read -r row || [ -n "$row" ]; do
    case $row in
      '' | '#'*) continue ;;
    esac
    name=${row%%=*} value=${row#*=}
    case " $switches " in
      *" $name "*) ;;
      *)
        echo "sensor-egress: unknown switch in $1: $name" >&2; return 2
        ;;
    esac
    case $value in
      true | false) eval "on_$name=$value" ;;
      *)
        echo "sensor-egress: $name must be true or false" >&2; return 2
        ;;
    esac
  done <"$1"
}

switch_is() {
  eval "[ \"\$on_$1\" = $2 ]"
}

# The running tasks of one service on this host, "container pid" per line.
tasks_of() {
  ids=$(docker ps -q --filter "label=com.docker.swarm.service.name=$1") || return 1
  for id in $ids; do
    # A task that ended since the listing has nothing left to close.
    pid=$(docker inspect -f '{{.State.Pid}}' "$id" 2>/dev/null) || continue
    [ "$pid" -gt 0 ] 2>/dev/null || continue
    echo "$id $pid"
  done
}

in_task() {
  pid=$1
  shift
  nsenter -t "$pid" -n "$@"
}

# The devices the task's default routes leave through.
ways_out() {
  routes=$(in_task "$1" ip -o route show default && in_task "$1" ip -o -6 route show default) ||
    return 1
  echo "$routes" | awk '{for (i = 1; i < NF; i++) if ($i == "dev" && $(i + 1) != "lo") print $(i + 1)}' | sort -u
}

reject_with() {
  [ "$1" = iptables ] && echo icmp-net-unreachable || echo icmp6-no-route
}

# closed PID DEVICES: both address families reject on every way out.
closed() {
  for ipt in iptables ip6tables; do
    in_task "$1" "$ipt" -w -C OUTPUT -j "$chain" 2>/dev/null || return 1
    for dev in $2; do
      in_task "$1" "$ipt" -w -C "$chain" -o "$dev" -j REJECT --reject-with "$(reject_with "$ipt")" \
        2>/dev/null || return 1
    done
  done
}

# Unreachable, not dropped: the program sees what it sees without a network.
close() {
  for ipt in iptables ip6tables; do
    in_task "$1" "$ipt" -w -N "$chain" 2>/dev/null || true
    in_task "$1" "$ipt" -w -F "$chain" || return 1
    in_task "$1" "$ipt" -w -A "$chain" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN || return 1
    for dev in $2; do
      in_task "$1" "$ipt" -w -A "$chain" -o "$dev" -j REJECT --reject-with "$(reject_with "$ipt")" ||
        return 1
    done
    in_task "$1" "$ipt" -w -C OUTPUT -j "$chain" 2>/dev/null ||
      in_task "$1" "$ipt" -w -I OUTPUT 1 -j "$chain" || return 1
  done
}

# Removes whatever exists of the chain; a task without it is not written to.
open() {
  for ipt in iptables ip6tables; do
    in_task "$1" "$ipt" -w -n -L "$chain" >/dev/null 2>&1 || continue
    while in_task "$1" "$ipt" -w -C OUTPUT -j "$chain" 2>/dev/null; do
      in_task "$1" "$ipt" -w -D OUTPUT -j "$chain" || return 1
    done
    in_task "$1" "$ipt" -w -F "$chain" || return 1
    in_task "$1" "$ipt" -w -X "$chain" || return 1
    echo "sensor-egress: $2 $ipt: way out open again"
  done
}

apply() {
  load "$1" || return 2
  failed=0
  for name in $switches; do
    for service in $(services_of "$name"); do
      list=$(tasks_of "$service") || return 1
      while read -r id pid; do
        [ -n "$id" ] || continue
        if switch_is "$name" false; then
          open "$pid" "$service" || failed=1
          continue
        fi
        if devs=$(ways_out "$pid"); then
          [ -n "$devs" ] || continue
          closed "$pid" "$devs" && continue
          if close "$pid" "$devs" && closed "$pid" "$devs"; then
            echo "sensor-egress: $service $id: way out closed ($name)"
            continue
          fi
        fi
        # Only a task that is still running counts as a failure.
        [ "$(docker inspect -f '{{.State.Pid}}' "$id" 2>/dev/null)" = "$pid" ] || continue
        echo "sensor-egress: $service $id: could not close the way out" >&2
        failed=1
      done <<EOF
$list
EOF
    done
  done
  return "$failed"
}

status() {
  load "$1" || return 2
  bad=0
  for name in $switches; do
    eval "value=\$on_$name"
    echo "$name=$value"
    for service in $(services_of "$name"); do
      list=$(tasks_of "$service") || return 1
      if [ -z "$list" ]; then
        echo "  $service: no task on this host"
        # A renamed or missing service must not look closed.
        [ "$value" = false ] || bad=1
        continue
      fi
      while read -r id pid; do
        state=open
        if devs=$(ways_out "$pid"); then
          if [ -z "$devs" ]; then
            state='closed (no route out)'
          elif closed "$pid" "$devs"; then
            state=closed
          fi
        else
          state=unknown
        fi
        # With a resolver on the host's loopback, Docker looks names up from the
        # host, past this rule.
        if [ "$state" = closed ] && grep -q '^# ExtServers:.*host(' "$proc/$pid/root/etc/resolv.conf" 2>/dev/null; then
          state='closed, but the host still looks up names for it'
        fi
        echo "  $service $id: $state"
        case $state in
          closed | 'closed (no route out)') ;;
          *) [ "$value" = false ] || bad=1 ;;
        esac
      done <<EOF
$list
EOF
    done
  done
  return "$bad"
}

rollback() {
  failed=0
  for name in $switches; do
    for service in $(services_of "$name"); do
      list=$(tasks_of "$service") || return 1
      while read -r id pid; do
        [ -n "$id" ] || continue
        open "$pid" "$service" || failed=1
      done <<EOF
$list
EOF
    done
  done
  return "$failed"
}

any_on() {
  for name in $switches; do
    switch_is "$name" true && return 0
  done
  return 1
}

watch_tasks() {
  since=$(date +%s)
  apply "$1"
  # All false: what an earlier setting closed is open again, and there is
  # nothing to watch. A change to the file needs a restart of the unit.
  if ! any_on; then
    echo 'sensor-egress: every switch is false, nothing to watch'
    return 0
  fi
  while :; do
    until=$((since + interval))
    { docker events --since "$since" --until "$until" --filter type=container \
      --filter event=start --format '{{.Actor.ID}}' || echo lost; } |
      while read -r event; do
        [ "$event" != lost ] || exit 1
        apply "$1"
      done
    since=$until
    apply "$1"
  done
}

case "${1:-}" in
  apply)
    [ "$#" -eq 2 ] || usage
    apply "$2"
    ;;
  watch)
    [ "$#" -eq 2 ] || usage
    watch_tasks "$2"
    ;;
  status)
    [ "$#" -eq 2 ] || usage
    status "$2"
    ;;
  rollback)
    [ "$#" -eq 1 ] || usage
    rollback
    ;;
  *) usage ;;
esac
