#!/usr/bin/env bash
set -euo pipefail

# Installs the ingest-time SHA-256 re-key for Dionaea captures (#4030).
# Run on the homeserver from a checkout of this repo. The script is copied to
# /usr/local/libexec because systemd cannot execute a script under /home here
# (SELinux). The unit only creates hardlinks: it never copies, moves or deletes
# a capture.

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
sudo -n install -m 0755 "$here/payload-sha256-rekey.py" /usr/local/libexec/apiary-payload-sha256-rekey.py
sudo -n install -m 0644 "$here/payload-sha256-rekey.service" /etc/systemd/system/payload-sha256-rekey.service
sudo -n install -m 0644 "$here/payload-sha256-rekey.path" /etc/systemd/system/payload-sha256-rekey.path
sudo -n systemctl daemon-reload
sudo -n systemctl enable --now payload-sha256-rekey.path
echo "payload-sha256-rekey path unit installed"
