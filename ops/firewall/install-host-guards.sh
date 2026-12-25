#!/usr/bin/env bash
# install-host-guards.sh homeserver|precision: install or update the host's
# Docker port guards from this checkout (#3587).
#
#   homeserver  home-wg-forward (the hub's port list, #3587) and
#               home-swarm-host-guard (host-mode and loopback-only swarm ports)
#               apiary-sensor-egress (the sensors' way out, off unless switched on)
#   precision   precision-swarm-host-guard
#
# Idempotent. Every file that changes is backed up next to the installed one.
# The new script goes in place before the unit restarts, because the restart's
# rollback has to know every chain the running version made. A restart leaves
# the ports unguarded for about a second. No firewalld reload.
#
# Over SSH on a host that has no guard yet, arm a rollback first:
#   systemd-run --unit=guard-deadman --on-active=600 \
#     /usr/local/libexec/apiary-home-swarm-host-guard rollback
# and `systemctl stop guard-deadman.timer` once a new SSH login works.
set -euo pipefail

host=${1:-}
case $host in
  homeserver) units=(home-wg-forward home-swarm-host-guard apiary-sensor-egress) ;;
  precision) units=(precision-swarm-host-guard) ;;
  *)
    echo "usage: install-host-guards.sh homeserver|precision" >&2; exit 2
    ;;
esac
[[ ${EUID} -eq 0 ]] || {
  echo "run as root" >&2; exit 1
}
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
libexec=${GUARD_LIBEXEC_DIR:-/usr/local/libexec}
etc=${GUARD_ETC_DIR:-/etc/apiary}
systemd=${GUARD_SYSTEMD_DIR:-/etc/systemd/system}
stamp=$(date -u +%Y%m%dT%H%M%SZ)

put() { # put MODE SOURCE TARGET
  if [[ -e $3 ]]; then
    cmp -s "$2" "$3" && return 0
    cp -a "$3" "$3.bak-$stamp"
  fi
  install -D -m "$1" "$2" "$3"
  echo "installed $3"
}

put 0755 "$here/home-swarm-host-guard.sh" "$libexec/apiary-home-swarm-host-guard"
if [[ $host == homeserver ]]; then
  put 0755 "$here/home-wg-forward.sh" "$libexec/apiary-home-wg-forward"
  put 0644 "$here/hosts/homeserver-wg-ports.txt" "$etc/homeserver-wg-ports.txt"
  put 0644 "$here/hosts/homeserver-swarm-loopback-ports.txt" "$etc/homeserver-swarm-loopback-ports.txt"
  put 0644 "$here/hosts/homeserver-swarm-task-hosts.txt" "$etc/homeserver-swarm-task-hosts.txt"
  put 0755 "$here/sensor-egress-guard.sh" "$libexec/apiary-sensor-egress-guard"
  # The switches are the host's: never overwrite a set one.
  [[ -e $etc/homeserver-sensor-egress.conf ]] ||
    put 0644 "$here/hosts/homeserver-sensor-egress.conf" "$etc/homeserver-sensor-egress.conf"
fi
for list in host builder; do
  put 0644 "$here/hosts/$host-swarm-$list-ports.txt" "$etc/$host-swarm-$list-ports.txt"
done
for unit in "${units[@]}"; do
  put 0644 "$here/$unit.service" "$systemd/$unit.service"
done
systemctl daemon-reload
for unit in "${units[@]}"; do
  systemctl enable "$unit.service"
  systemctl restart "$unit.service"
  systemctl is-active "$unit.service"
done
