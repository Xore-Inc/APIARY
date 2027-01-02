#!/usr/bin/env bash
set -euo pipefail

# Installs the steady-sensor freshness check (#4183) on the homeserver. Run
# after `git pull`; re-run after each change to sensor-freshness-watch.py.
# The check is copied to /usr/local/libexec because systemd cannot execute a
# script under /home on this host (SELinux). It only reads Elasticsearch
# and never writes an index.

[ "$(id -u)" = 0 ] || exec sudo -n "$0" "$@"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Every write is announced to the host's file check first (#5178).
# shellcheck source=scripts/lib/announce.sh
. "$here/lib/announce.sh"
# The check loads watch_outcome.py from beside itself.
put 0644 "$here/lib/watch_outcome.py" /usr/local/libexec/watch_outcome.py
put 0755 "$here/sensor-freshness-watch.py" /usr/local/libexec/apiary-sensor-freshness-watch.py
# #3478: the decoy check's sender, and the directory its record lives in.
put 0755 "$here/apiary-decoy-check.py" /usr/local/libexec/apiary-decoy-check.py
install -d -m 0755 /var/lib/apiary-decoy-check
put 0644 "$here/sensor-freshness-watch.service" /etc/systemd/system/sensor-freshness-watch.service
put 0644 "$here/sensor-freshness-watch.timer" /etc/systemd/system/sensor-freshness-watch.timer
systemctl daemon-reload
announce_enable sensor-freshness-watch.timer
systemctl enable --now sensor-freshness-watch.timer
systemctl start sensor-freshness-watch.service
echo "sensor-freshness-watch timer installed"
