#!/usr/bin/env bash
set -euo pipefail

# Installs the host readiness probe for the Payload Workbench analyzer catalog
# (#4031). Run on the homeserver after `git pull`; re-run after each change to
# the probe. The probe is copied to /usr/local/libexec because systemd cannot
# execute a script under /home on this host (SELinux).
#
# Read-only on the host except for the report it writes to the dashboard state
# volume: it reads unit states, VM states and the Ghidra defaults file, and it
# never starts a unit, a VM, or a runner.

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
sudo -n install -m 0755 "$here/analyzer-readiness-probe.py" /usr/local/libexec/apiary-analyzer-readiness-probe.py
sudo -n install -m 0644 "$here/analyzer-readiness.service" /etc/systemd/system/analyzer-readiness.service
sudo -n install -m 0644 "$here/analyzer-readiness.timer" /etc/systemd/system/analyzer-readiness.timer
sudo -n systemctl daemon-reload
sudo -n systemctl enable --now analyzer-readiness.timer
sudo -n systemctl start analyzer-readiness.service
echo "analyzer-readiness timer installed"
