#!/usr/bin/env bash
# Installs the pcap-sync watchdog (#4353) on the homeserver. Re-run after a
# `git pull` that changes it. A replaced file is kept as
# <file>.bak-pcapwd-<UTC timestamp>. The script is copied to /usr/local/libexec
# because systemd cannot execute from /home on this host (SELinux).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ts=$(date -u +%Y%m%dT%H%M%SZ)
put() { # put <mode> <src> <dst>
  if [ -e "$3" ] && ! cmp -s "$2" "$3"; then sudo -n cp -p "$3" "$3.bak-pcapwd-$ts"; fi
  sudo -n install -m "$1" -o root -g root "$2" "$3"
}
# The rule for what a recording is; the watchdog reads it from beside itself.
put 0644 "$here/../swarm/stacks/elk/configs/pcap-recording.ere" /usr/local/libexec/apiary-pcap-recording.ere
put 0755 "$here/pcap-sync-watchdog.sh" /usr/local/libexec/apiary-pcap-sync-watchdog.sh
put 0644 "$here/apiary-pcap-sync-watchdog.service" /etc/systemd/system/apiary-pcap-sync-watchdog.service
put 0644 "$here/apiary-pcap-sync-watchdog.timer" /etc/systemd/system/apiary-pcap-sync-watchdog.timer
sudo -n systemctl daemon-reload
sudo -n systemctl enable --now apiary-pcap-sync-watchdog.timer
sudo -n systemctl start apiary-pcap-sync-watchdog.service
echo "pcap-sync watchdog installed"
