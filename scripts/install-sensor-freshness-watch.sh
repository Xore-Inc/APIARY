#!/usr/bin/env bash
set -euo pipefail

# Installs the steady-sensor freshness check (#4183) on the homeserver. Run
# after `git pull`; re-run after each change to sensor-freshness-watch.py.
# The check is copied to /usr/local/libexec because systemd cannot execute a
# script under /home on this host (SELinux). Read-only: it queries Elasticsearch
# and never writes an index.

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
sudo -n install -m 0755 "$here/sensor-freshness-watch.py" /usr/local/libexec/apiary-sensor-freshness-watch.py
# #3478: the decoy check's sender, and the directory its record lives in.
sudo -n install -m 0755 "$here/apiary-decoy-check.py" /usr/local/libexec/apiary-decoy-check.py
sudo -n install -d -m 0755 /var/lib/apiary-decoy-check
sudo -n install -m 0644 "$here/sensor-freshness-watch.service" /etc/systemd/system/sensor-freshness-watch.service
sudo -n install -m 0644 "$here/sensor-freshness-watch.timer" /etc/systemd/system/sensor-freshness-watch.timer
sudo -n systemctl daemon-reload
sudo -n systemctl enable --now sensor-freshness-watch.timer
sudo -n systemctl start sensor-freshness-watch.service
echo "sensor-freshness-watch timer installed"
