#!/bin/sh
# homeserver-admin-guard.sh: who on the VPS may open the homeserver's admin
# ports over WireGuard: Arcane, the Keycloak admin console and Keycloak itself.
#
# The VPS is the public side, and every container here leaves for the homeserver
# with the same address (10.8.0.1), so the homeserver cannot tell them apart.
# This host can. Allowed, everything else to ADMIN_PORTS is logged
# ("apiary-admin-ports: ") and dropped:
#
# - Keycloak's port from the bridge KEYCLOAK_IFS. Only the vps-edge stack's
#   Keycloak relay, the way of every public sign-in, is attached to it
#   (install-homeserver-admin-guard.sh makes the network).
# - Arcane's port from the host process with the user ID AGENT_UID, the Arcane
#   edge agent. Other host-network containers, portbridge above all, run as
#   other users.
#
# Forwarded traffic passes DOCKER-USER, host processes pass OUTPUT; both chains
# hold NEW flows only, so applying cuts no open connection. IPv4 only: wg0 has no
# IPv6 address.
#
# Usage (root): homeserver-admin-guard.sh apply | render | rollback | status
set -eu

forward=APIARY-ADMIN-FWD
output=APIARY-ADMIN-OUT
homeserver=${HOMESERVER:-10.8.0.2}
ports=${ADMIN_PORTS:-3552,9443,18080,18090}
keycloak_ifs=${KEYCLOAK_IFS:-br-kc-egress}
keycloak_port=${KEYCLOAK_PORT:-18080}
agent_uid=${AGENT_UID:-65532}
agent_port=${AGENT_PORT:-3552}

# HOOK CHAIN: the jump sits first in HOOK, exactly once.
hook() {
  while iptables -w -C "$1" -j "$2" 2>/dev/null; do iptables -w -D "$1" -j "$2"; done
  iptables -w -I "$1" 1 -j "$2"
}

unhook() {
  while iptables -w -C "$1" -j "$2" 2>/dev/null; do iptables -w -D "$1" -j "$2"; done
  if iptables -w -n -L "$2" >/dev/null 2>&1; then
    iptables -w -F "$2"
    iptables -w -X "$2"
  fi
}

# CHAIN: the closing rules.
drop_rest() {
  match="-d $homeserver/32 -p tcp -m multiport --dports $ports -m conntrack --ctstate NEW"
  echo "-A $1 $match -m limit --limit 6/min -j LOG --log-prefix \"apiary-admin-ports: \" --log-level 4"
  echo "-A $1 $match -j DROP"
}

render() {
  echo '*filter'
  # Declaring a chain in a --noflush restore empties it: old and new rules
  # change places in one transaction.
  echo ":$forward - [0:0]"
  echo ":$output - [0:0]"
  for iface in $keycloak_ifs; do
    echo "-A $forward -i $iface -d $homeserver/32 -p tcp --dport $keycloak_port -j RETURN"
  done
  drop_rest "$forward"
  echo "-A $output -d $homeserver/32 -p tcp --dport $agent_port -m owner --uid-owner $agent_uid -j RETURN"
  drop_rest "$output"
  echo COMMIT
}

case "${1:-}" in
  apply)
    # At boot this runs before dockerd, which then keeps the chain it finds.
    iptables -w -n -L DOCKER-USER >/dev/null 2>&1 || iptables -w -N DOCKER-USER
    render | iptables-restore -w --noflush
    hook DOCKER-USER "$forward"
    hook OUTPUT "$output"
    ;;
  render) render ;;
  rollback)
    unhook DOCKER-USER "$forward"
    unhook OUTPUT "$output"
    ;;
  status)
    iptables -w -S DOCKER-USER
    iptables -w -S OUTPUT
    iptables -w -v -n -L "$forward"
    iptables -w -v -n -L "$output"
    ;;
  *)
    echo 'usage: homeserver-admin-guard.sh apply|render|rollback|status' >&2
    exit 2
    ;;
esac
