#!/bin/sh
# Install the web origin guard on the VPS (#4189). Run as root from the repo's
# vps/ directory (or with its path). Idempotent: re-running replaces the script
# and units, keeps the live Cloudflare list, and re-applies the chain.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" -eq 0 ] || { echo 'run as root' >&2; exit 1; }
install -m 0755 "$here/cloudflare-origin-guard.sh" /usr/local/libexec/apiary-cf-origin-guard
install -d -m 0755 /etc/apiary
if [ ! -e /etc/apiary/cloudflare-ips-v4.txt ]; then
    install -m 0644 "$here/cloudflare-ips-v4.txt" /etc/apiary/cloudflare-ips-v4.txt
fi
for unit in apiary-cf-origin-guard.service apiary-cf-origin-refresh.service apiary-cf-origin-refresh.timer; do
    install -m 0644 "$here/$unit" "/etc/systemd/system/$unit"
done
systemctl daemon-reload
systemctl enable apiary-cf-origin-guard.service apiary-cf-origin-refresh.timer
# An active unit is re-applied in place (one iptables-restore transaction, no
# gap); a restart would run the rollback first.
if systemctl is-active --quiet apiary-cf-origin-guard.service; then
    /usr/local/libexec/apiary-cf-origin-guard apply
else
    systemctl start apiary-cf-origin-guard.service
fi
systemctl start apiary-cf-origin-refresh.timer
/usr/local/libexec/apiary-cf-origin-guard status
