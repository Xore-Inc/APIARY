#!/usr/bin/env bash
# Installs the sandbox live view bridge and the recording pieces (#4220) on the
# sandbox host. Idempotent; existing files are kept as *.bak-live-<UTC>.
#
#   sudo sandbox/live/install-live.sh            install / update, enable, start
#   sudo sandbox/live/install-live.sh --check    report only
#
# What it does:
#   - group apiary-live (system): the dashboard container joins it (compose
#     group_add, APIARY_LIVE_GID) to reach the bridge socket; its gid is printed;
#   - /usr/local/libexec/honeypot-sandbox/live/: live_common.py, live_bridge.py,
#     live_feed.py, live_control.py (#4338), guest_telemetry.py and
#     cape_monitor.py (#4370),
#     recorder.py, recordings_purge.py;
#   - /etc/tmpfiles.d/apiary-live.conf: /run/apiary-live/{active,sock};
#   - /etc/apiary/live-view-key: generated once (root 0600, 32 random bytes as
#     hex), never printed; the backend's LIVE_VIEW_KEY must hold the same value;
#   - the pinned ffmpeg image the recorder runs;
#   - honeypot-sandbox-live.service and honeypot-sandbox-recordings-purge.timer.
set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
dest=/usr/local/libexec/honeypot-sandbox/live
key=/etc/apiary/live-view-key
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
image="$(python3 -I -c 'import sys; sys.path.insert(0, sys.argv[1]); import recorder; print(recorder.FFMPEG_IMAGE)' "$here")"

check() {
  local rc=0
  getent group apiary-live >/dev/null && echo "group apiary-live gid $(getent group apiary-live | cut -d: -f3)" || {
    echo "group apiary-live missing"
    rc=1
  }
  for f in live_common.py live_bridge.py live_feed.py live_control.py recorder.py recordings_purge.py live_session.py geo_mmdb.py guest_telemetry.py cape_monitor.py linux_replay.py; do
    if cmp -s "$here/$f" "$dest/$f"; then echo "$dest/$f current"; else
      echo "$dest/$f differs or missing"
      rc=1
    fi
  done
  if [[ -f $key ]]; then
    stat -c '%U %a' "$key" | grep -qx 'root 600' && echo "$key root 0600" || {
      echo "$key has the wrong owner/mode"
      rc=1
    }
  else
    echo "$key missing"
    rc=1
  fi
  systemctl is-active --quiet honeypot-sandbox-live.service && echo "honeypot-sandbox-live active" || {
    echo "honeypot-sandbox-live not active"
    rc=1
  }
  systemctl is-active --quiet honeypot-sandbox-recordings-purge.timer && echo "recordings purge timer active" || {
    echo "recordings purge timer not active"
    rc=1
  }
  [[ -S /run/apiary-live/sock/bridge.sock ]] && stat -c 'socket %U:%G %a' /run/apiary-live/sock/bridge.sock || {
    echo "no bridge socket"
    rc=1
  }
  docker image inspect "$image" >/dev/null 2>&1 && echo "ffmpeg image present" || {
    echo "ffmpeg image missing ($image)"
    rc=1
  }
  return $rc
}

if [[ ${1:-} == --check ]]; then
  check
  exit $?
fi
[[ $EUID -eq 0 ]] || {
  echo "run as root" >&2; exit 1
}

getent group apiary-live >/dev/null || groupadd --system apiary-live

install -d -m 0755 "$dest"
for f in live_common.py live_bridge.py live_feed.py live_control.py recorder.py recordings_purge.py live_session.py geo_mmdb.py guest_telemetry.py cape_monitor.py linux_replay.py; do
  if [[ -f $dest/$f ]] && ! cmp -s "$here/$f" "$dest/$f"; then
    cp -a "$dest/$f" "$dest/$f.bak-live-$stamp"
  fi
  install -m 0755 -o root -g root "$here/$f" "$dest/$f"
done

install -m 0644 -o root -g root "$here/apiary-live.tmpfiles.conf" /etc/tmpfiles.d/apiary-live.conf
systemd-tmpfiles --create /etc/tmpfiles.d/apiary-live.conf

install -d -m 0755 /etc/apiary
if [[ ! -f $key ]]; then
  (
    umask 077
    openssl rand -hex 32 >"$key"
  )
fi
chown root:root "$key"
chmod 0600 "$key"

docker image inspect "$image" >/dev/null 2>&1 || docker pull -q "$image" >/dev/null

for unit in honeypot-sandbox-live.service honeypot-sandbox-recordings-purge.service honeypot-sandbox-recordings-purge.timer; do
  if [[ -f /etc/systemd/system/$unit ]] && ! cmp -s "$here/$unit" "/etc/systemd/system/$unit"; then
    cp -a "/etc/systemd/system/$unit" "/etc/systemd/system/$unit.bak-live-$stamp"
  fi
  install -m 0644 -o root -g root "$here/$unit" "/etc/systemd/system/$unit"
done
command -v restorecon >/dev/null && restorecon -R "$dest" /etc/systemd/system/honeypot-sandbox-live.service \
  /etc/systemd/system/honeypot-sandbox-recordings-purge.* /etc/tmpfiles.d/apiary-live.conf "$key" 2>/dev/null || true
systemctl daemon-reload
systemctl enable --now honeypot-sandbox-recordings-purge.timer >/dev/null
systemctl enable honeypot-sandbox-live.service >/dev/null
systemctl restart honeypot-sandbox-live.service
check
