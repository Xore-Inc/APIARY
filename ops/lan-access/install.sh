#!/usr/bin/env bash
# Open the two private admin UIs to LAN browsers on the homeserver:
#
#   Arcane                   http://LAN_ADDR:3552
#   Keycloak admin console   http://LAN_ADDR:18090/admin/master/console/
#
# With apiary-admin-tls.service installed (install-admin-tls.sh) both also answer
# with a trusted certificate on port 9443, on the LAN and the hub address:
#
#   https://arcane.DOMAIN:9443
#   https://keycloak.DOMAIN:9443/admin/master/console/
#
# ADMIN_TLS_REDIRECT=yes in /etc/apiary/admin-tls.env turns the two plain
# addresses into redirects. Set it once a sign-in over HTTPS has worked.
#
# Both services publish on the hub address 10.8.0.2 only, which LAN machines
# have no route to. A systemd socket on the LAN address forwards to it and takes
# connections from LAN_NET, the WireGuard net and each SOURCE alone. A SOURCE is
# a machine or net outside LAN_NET that is routed to this host. Name every one on
# each run: the sockets take the list as given. A firewall rule of a source that
# is no longer listed stays until it is removed by hand. Root, idempotent.
#
#   install.sh LAN_ADDR LAN_NET [SOURCE...]
#   e.g. 192.0.2.10 192.0.2.0/24 198.51.100.7/32
set -euo pipefail

[[ ${EUID} -eq 0 && $# -ge 2 ]] || {
  echo "usage (root): $0 LAN_ADDR LAN_NET [SOURCE...]" >&2
  exit 2
}
lan_addr=$1
sources=("${@:2}")
for source in "${sources[@]}"; do
  [[ $source =~ ^[0-9]+(\.[0-9]+){3}/([1-9]|[12][0-9]|3[0-2])$ ]] || {
    echo "not an IPv4 net in CIDR form: $source" >&2
    exit 2
  }
done
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
units=/etc/systemd/system

arcane=10.8.0.2:3552 keycloak=10.8.0.2:18080 domain=
if [[ -f /etc/apiary/admin-tls.env ]]; then
  # shellcheck source=/dev/null
  source /etc/apiary/admin-tls.env
  domain=$ADMIN_TLS_DOMAIN
  if [[ ${ADMIN_TLS_REDIRECT:-no} == yes ]]; then
    arcane=127.0.0.1:18552 keycloak=127.0.0.1:18553
  fi
fi

# add_rule ZONE SOURCE PORT: runtime and permanent separately, because a reload
# would drop Docker's rules.
add_rule() {
  local rule="rule family=ipv4 source address=$2 port port=$3 protocol=tcp accept"
  firewall-cmd -q --zone="$1" --add-rich-rule="$rule"
  firewall-cmd -q --permanent --zone="$1" --add-rich-rule="$rule"
}

if command -v setsebool >/dev/null && selinuxenabled; then
  # Both sockets run in systemd-socket-proxyd's own domain, which may use only a
  # few labelled ports by default. The booleans apply to that domain alone.
  for boolean in systemd_socket_proxyd_bind_any systemd_socket_proxyd_connect_any; do
    [[ $(getsebool "$boolean") == *on ]] || setsebool -P "$boolean" on
  done
fi

# NAME PORT TARGET PATH-TO-CHECK
while read -r name port target check; do
  hub_listen=
  if [[ $name == admin-tls ]]; then
    [[ -n $domain ]] || continue
    hub_listen=ListenStream=10.8.0.2:$port
  fi
  for kind in socket service; do
    sed -e "s|@NAME@|$name|g" -e "s|@PORT@|$port|g" -e "s|@TARGET@|$target|g" \
      -e "s|@LAN_ADDR@|$lan_addr|g" -e "s|@SOURCES@|${sources[*]}|g" \
      -e "s|@HUB_LISTEN@|$hub_listen|g" \
      "$here/apiary-lan-NAME.$kind" |
      install -m 0644 /dev/stdin "$units/apiary-lan-$name.$kind"
  done
  if command -v restorecon >/dev/null; then restorecon "$units/apiary-lan-$name".*; fi
  if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
    for source in "${sources[@]}"; do add_rule public "$source" "$port"; done
    if [[ -n $hub_listen ]] && firewall-cmd --info-zone=apiary-swarm >/dev/null 2>&1; then
      add_rule apiary-swarm 10.8.0.0/24 "$port"
    fi
  fi
  systemctl daemon-reload
  systemctl enable "apiary-lan-$name.socket"
  systemctl stop "apiary-lan-$name.service"
  systemctl restart "apiary-lan-$name.socket"
  if [[ -n $hub_listen ]]; then
    for host in arcane keycloak; do
      for addr in "$lan_addr" 10.8.0.2; do
        curl -sS -o /dev/null -m 10 --resolve "$host.$domain:$port:$addr" "https://$host.$domain:$port/" </dev/null
      done
    done
    echo "$name: https on port $port"
    continue
  fi
  curl -fsS -o /dev/null -m 10 "http://$lan_addr:$port$check" </dev/null
  echo "$name: http://$lan_addr:$port"
done <<TABLE
admin-tls 9443 127.0.0.1:9443 -
arcane 3552 $arcane /api/health
keycloak 18090 $keycloak /realms/master
TABLE
