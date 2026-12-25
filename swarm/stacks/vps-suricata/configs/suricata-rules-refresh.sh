#!/bin/sh
set -eu

# #116: suricata-update only ever ran once, at deploy time -- the one-shot
# suricata-update service (docker-compose.yml), gated by suricata's
# depends_on: service_completed_successfully so a fresh volume never starts
# Suricata with zero rules. ET Open, OISF TrafficID, abuse.ch SSLBL, and
# tgreen/hunting all publish on their own upstream cadence, independent of
# when this repo happens to deploy -- once deploys space out, the ruleset
# silently goes stale with no signal anywhere.
#
# This is a SEPARATE standing service, not a change to that one-shot:
# turning suricata-update itself into a loop would break its
# service_completed_successfully gate (a loop never exits, so Suricata
# would never start on a fresh deploy/volume). This service's own
# depends_on: suricata: condition: service_started means it plays no part
# in that cold-start guarantee -- it only keeps an already-running
# Suricata's rules current afterward.
#
# Reload: no unix-command control socket is configured in suricata.yaml,
# so suricata-update itself has no live-reload path here (--no-reload is
# kept). The mechanism below -- SIGUSR2, Suricata's own documented
# live-rule-reload signal, sent to PID 1 in the shared namespace this
# container joins via docker-compose.yml's `pid: "service:suricata"` (no
# docker.sock needed) -- is real and was verified working: Suricata logged
# "rule reload starting" then "62843 rules successfully loaded, 0 rules
# failed, 0 rules skipped".
#
# It is disabled by default (ENABLE_LIVE_RELOAD unset) because that same
# live test OOM-killed Suricata a few seconds later: dmesg confirmed a
# cgroup OOM kill against suricata's 768M memory limit
# (docker-compose.yml). A live reload builds the entire new detection
# engine while the old one is still active (no detection gap), so memory
# roughly doubles for the transition -- 768M has no headroom for that with
# today's ~63k-rule set, even though it's enough for steady-state. Docker's
# restart: unless-stopped brought Suricata back within seconds and it
# rejoined the interface cleanly, but repeating that every refresh cycle,
# unattended, on a live IDS is not acceptable. Raise suricata's memory
# limit first (with headroom measured against a real reload, not guessed),
# then set ENABLE_LIVE_RELOAD=1. Until then this service only keeps rules
# fresh on disk -- the next deploy or manual restart picks them up.
# #4339: live reload is enabled in docker-compose.yml since Suricata's limit
# was raised to 1536M (a measured reload peaked at 755 MiB of the old 768M).
# Every refresh also writes its outcome (time, status, rule count, SHA-256 of
# suricata.rules, whether the engine reloaded) to /status/rules-refresh.json,
# next to the Suricata logs the homeserver reads; the feed freshness panel and
# alarm (#4339) read it from there.
status_dir="${STATUS_DIR:-/status}"
write_status() { # write_status <ok|failed> <reloaded true|false> [error]
  [ -d "$status_dir" ] || return 0
  rules=/var/lib/suricata/rules/suricata.rules
  count=$(grep -c '^alert\|^drop\|^pass\|^reject' "$rules" 2>/dev/null || true)
  sum=$(sha256sum "$rules" 2>/dev/null | cut -d' ' -f1)
  now=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  updated=$now
  # `|| true`: under `set -eu` a failed substitution in the last command of an
  # || list ends the script, and before the first refresh there is no file
  # to read yet (seen live 2026-12-04: the container restarted instead).
  if [ "$1" != ok ]; then
    updated=$(sed -n 's/.*"updated_at": "\([^"]*\)".*/\1/p' "$status_dir/rules-refresh.json" 2>/dev/null || true)
  fi
  printf '{"status": "%s", "attempted_at": "%s", "updated_at": "%s", "rules": %s, "rules_sha256": "%s", "reloaded": %s, "error": "%s"}\n' \
    "$1" "$now" "$updated" "${count:-0}" "$sum" "$2" "${3:-}" >"$status_dir/rules-refresh.json.tmp" &&
    mv "$status_dir/rules-refresh.json.tmp" "$status_dir/rules-refresh.json"
}
enable_live_reload="${ENABLE_LIVE_RELOAD:-}"

interval="${REFRESH_INTERVAL_SECONDS:-21600}" # 6h -- ET Open and friends do not publish more often than this
# #4791: one source timing out (abuse.ch ja3, 2026-12-18) fails the whole run,
# and waiting the full 6 h to try again left the feed row failed for hours. A
# failed run is retried after this much shorter wait instead.
retry_interval="${RETRY_INTERVAL_SECONDS:-1800}"
start_delay="${START_DELAY:-21600}" # first refresh well after the deploy-time suricata-update already ran

# #3595: the swarm stack vps-suricata cannot share Suricata's PID namespace,
# so there the reload goes over Suricata's unix command socket on a volume
# both tasks mount (suricata.yaml `unix-command`). `reload-rules` returns
# once the new rules are loaded, so success here means the engine runs them.
# The Compose service (pid: service:suricata) keeps the SIGUSR2 path when
# there is no socket.
command_socket="${SURICATA_COMMAND_SOCKET:-/var/run/suricata/suricata-command.socket}"

reload_suricata() {
  if [ -z "$enable_live_reload" ]; then
    echo "suricata-rules-refresh: rules on disk refreshed; live reload is disabled (ENABLE_LIVE_RELOAD unset) -- see this script's header" >&2
    return 0
  fi
  if [ -S "$command_socket" ]; then
    if out=$(suricatasc -c reload-rules "$command_socket" 2>&1) &&
      printf '%s' "$out" | grep -q '"return": *"OK"'; then
      echo "suricata-rules-refresh: live rule reload over $command_socket: $out" >&2
      return 0
    fi
    echo "suricata-rules-refresh: reload-rules over $command_socket failed: $out" >&2
    return 1
  fi
  # PID 1 is this script itself when no namespace is shared (the stack
  # without its socket): never signal ourselves.
  if [ "$$" = 1 ] || ! kill -0 1 2>/dev/null; then
    echo "suricata-rules-refresh: no command socket at $command_socket and no shared PID namespace, skipping reload" >&2
    return 1
  fi
  kill -USR2 1
  echo "suricata-rules-refresh: sent SIGUSR2 (live rule reload) to suricata (pid 1 in the shared namespace)" >&2
}

# suricata-update keeps the cached copy of a source it cannot download and
# still exits 0, so tgreen/hunting went unnoticed for weeks (#5432). The run's
# output names the failed addresses; this turns them into source names. A run
# with one of them counts as failed: `updated_at` stays where it was, and the
# feed freshness alarm fires once that is older than its 18 h window.
run_log="${RUN_LOG:-/tmp/suricata-update.log}"
index="${SOURCE_INDEX:-/var/lib/suricata/update/cache/index.yaml}"
failed_sources() { # failed_sources -> "name, name" or nothing
  sed -n 's/.*Failed to fetch \(https\{0,1\}:\/\/[^ ,]*\).*/\1/p' "$run_log" 2>/dev/null | sed 's/:$//' | sort -u | while read -r url; do
    name=$(awk -v u="$url" '/^  [^ ].*:$/ { n = substr($1, 1, length($1) - 1) } $1 == "url:" && $2 == u { print n; exit }' "$index" 2>/dev/null || true)
    # No entry in the index (a templated address): the address itself,
    # without a query string, which can hold a code.
    printf '%s\n' "${name:-${url%%\?*}}"
  done | tr -cd 'A-Za-z0-9._:/\n-' | paste -s -d ' ' -
}

run_update() {
  rc=0
  suricata-update \
    --local /custom/rules \
    --suricata-conf /custom/suricata.yaml \
    --disable-conf /custom/disable.conf \
    --no-reload >"$run_log" 2>&1 || rc=$?
  cat "$run_log"
  return "$rc"
}

sleep "$start_delay"

while true; do
  : >"$run_log"
  if suricata-update update-sources &&
    suricata-update enable-source et/open &&
    suricata-update enable-source oisf/trafficid &&
    suricata-update enable-source abuse.ch/sslbl-blacklist &&
    suricata-update enable-source abuse.ch/sslbl-ja3 &&
    suricata-update enable-source etnetera/aggressive &&
    suricata-update enable-source tgreen/hunting &&
    { suricata-update disable-source ptresearch/attackdetection || true; } &&
    run_update
  then
    failed=$(failed_sources)
    status=ok
    error=""
    if [ -n "$failed" ]; then
      status=failed
      error="download failing, cached copy in use: $failed"
      echo "suricata-rules-refresh: $error" >&2
    fi
    if reload_suricata; then
      reloaded=false
      [ -n "$enable_live_reload" ] && reloaded=true
    else
      reloaded=false
      error="${error:+$error; }rules on disk refreshed, live reload failed"
      echo "suricata-rules-refresh: update succeeded but reload failed -- rules on disk are fresh, the running process is not yet" >&2
    fi
    write_status "$status" "$reloaded" "$error"
  else
    failed=$(failed_sources)
    write_status failed false "suricata-update failed${failed:+: $failed}"
    echo "suricata-rules-refresh: suricata-update failed; retrying in ${retry_interval}s" >&2
    sleep "$retry_interval"
    continue
  fi
  sleep "$interval"
done
