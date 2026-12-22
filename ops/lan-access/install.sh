#!/usr/bin/env bash
# Open the two private admin UIs to LAN browsers on the homeserver:
#
#   Arcane                   http://LAN_ADDR:3552
#   Keycloak admin console   http://LAN_ADDR:18090/admin/master/console/
#
# Both services publish on the hub address 10.8.0.2 only, which LAN machines
# have no route to. A systemd socket on the LAN address forwards to it and takes
# connections from LAN_NET and the WireGuard net alone. Root, idempotent.
#
#   install.sh LAN_ADDR LAN_NET      e.g. 192.0.2.10 192.0.2.0/24
set -euo pipefail

[[ ${EUID} -eq 0 && $# -eq 2 ]] || {
  echo "usage (root): $0 LAN_ADDR LAN_NET" >&2
  exit 2
}
lan_addr=$1 lan_net=$2
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
units=/etc/systemd/system

if command -v setsebool >/dev/null && selinuxenabled; then
  # Both sockets run in systemd-socket-proxyd's own domain, which may use only a
  # few labelled ports by default. The booleans apply to that domain alone.
  for boolean in systemd_socket_proxyd_bind_any systemd_socket_proxyd_connect_any; do
    [[ $(getsebool "$boolean") == *on ]] || setsebool -P "$boolean" on
  done
fi

# NAME PORT TARGET PATH-TO-CHECK
while read -r name port target check; do
  for kind in socket service; do
    sed -e "s|@NAME@|$name|g" -e "s|@PORT@|$port|g" -e "s|@TARGET@|$target|g" \
      -e "s|@LAN_ADDR@|$lan_addr|g" -e "s|@LAN_NET@|$lan_net|g" \
      "$here/apiary-lan-NAME.$kind" |
      install -m 0644 /dev/stdin "$units/apiary-lan-$name.$kind"
  done
  if command -v restorecon >/dev/null; then restorecon "$units/apiary-lan-$name".*; fi
  if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
    # Runtime and permanent separately: a reload would drop Docker's rules.
    rule="rule family=ipv4 source address=$lan_net port port=$port protocol=tcp accept"
    firewall-cmd -q --zone=public --add-rich-rule="$rule"
    firewall-cmd -q --permanent --zone=public --add-rich-rule="$rule"
  fi
  systemctl daemon-reload
  systemctl enable "apiary-lan-$name.socket"
  systemctl stop "apiary-lan-$name.service"
  systemctl restart "apiary-lan-$name.socket"
  curl -fsS -o /dev/null -m 10 "http://$lan_addr:$port$check" </dev/null
  echo "$name: http://$lan_addr:$port"
done <<'TABLE'
arcane 3552 10.8.0.2:3552 /api/health
keycloak 18090 10.8.0.2:18080 /realms/master
TABLE
