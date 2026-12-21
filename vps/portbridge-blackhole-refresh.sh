#!/bin/sh
set -eu

# #268: keep portbridge's mass-scanner blackhole list (BLACKHOLE_LIST,
# blackhole.go) fresh. Same source T-Pot's blackhole.sh uses
# (docker/tpotinit/dist/bin/blackhole.sh) -- stamparm/maltrail's own
# mass_scanner.txt, one IPv4 address per line with a trailing
# "# host.example.com" comment. T-Pot re-downloads when its local copy is
# more than 30 days old; this refreshes on a shorter, configurable interval
# since portbridge's own reload (blackholeReloadInterval, 15m) is cheap and
# there is no reason to let the list go nearly a month stale by default.
#
# This is a separate, opt-in sidecar (docker-compose.yml's "blackhole"
# compose profile -- `docker compose --profile blackhole up`), not a change
# to portbridge itself: portbridge only ever reads a local file
# (BLACKHOLE_LIST) and never fetches anything over the network, so a
# deployment that doesn't want this feature at all can leave the profile
# inactive and portbridge behaves exactly as if BLACKHOLE_LIST were unset --
# see blackhole.go's newBlackhole/reload, which both treat a missing file as
# "no blocklist yet," not an error.
#
# Downloads atomically (temp file + rename) so portbridge's own mtime-based
# reload (which reads the file only after Stat shows the mtime moved) never
# observes a partially-written file.
#
# #4929: maltrail moved the list from trails/static/ to data/ (the old path
# answers 404), and a failed download used to wait a whole REFRESH interval
# before the next try. It now retries after RETRY_INTERVAL_SECONDS, so a
# transient failure costs an hour, not a day. The stack's healthcheck reads
# the list's age, so a refresh that never succeeds shows as unhealthy instead
# of a live process doing nothing. On the VPS, GitHub's TLS is re-signed by
# the host's endpoint proxy; the service mounts the host's CA bundle as
# CURL_CA_BUNDLE (stack.yml, vps/docker-compose.yml).

url="${BLACKHOLE_LIST_URL:-https://raw.githubusercontent.com/stamparm/maltrail/master/data/mass_scanner.txt}"
dest="${BLACKHOLE_LIST:-/blackhole/mass_scanner.txt}"
interval="${REFRESH_INTERVAL_SECONDS:-86400}" # 24h -- the upstream list does not churn faster than this
retry="${RETRY_INTERVAL_SECONDS:-3600}"       # after a failed or refused download

mkdir -p "$(dirname "$dest")"

while true; do
  tmp="${dest}.tmp.$$"
  wait_for="$retry"
  if curl -fsSL --max-time 60 -o "$tmp" "$url"; then
    # Sanity check, same spirit as blackhole.sh's own myBASELINE=500 guard:
    # refuse a truncated/empty/error-page download rather than replacing a
    # good list with a useless one. The real list is currently ~19k entries;
    # 500 is a generous floor that only catches genuinely broken downloads.
    # grep -c prints 0 AND exits 1 on no match; `|| echo 0` made that "0\n0".
    count=$(grep -c -E '^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' "$tmp" 2>/dev/null) || count=0
    if [ "$count" -ge 500 ]; then
      mv -f "$tmp" "$dest"
      echo "portbridge-blackhole-refresh: updated $dest ($count addresses)" >&2
      wait_for="$interval"
    else
      echo "portbridge-blackhole-refresh: downloaded list only has $count addresses (want >=500) -- keeping existing $dest, will retry in ${retry}s" >&2
      rm -f "$tmp"
    fi
  else
    echo "portbridge-blackhole-refresh: download failed; keeping existing $dest, will retry in ${retry}s" >&2
    rm -f "$tmp"
  fi
  sleep "$wait_for"
done
