#!/bin/sh
# Install homeserver-admin-guard.sh on the VPS, and make the network that gives
# the vps-edge stack's Keycloak relay a bridge of its own. Root, idempotent.
# Run it before the vps-edge stack is deployed: the stack expects the network.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
[ "$(id -u)" -eq 0 ] || {
  echo 'run as root' >&2; exit 1
}

# A swarm-scoped bridge takes its settings from a config-only network on the node
# that runs the task, which is how it gets a fixed interface name.
network=vps-keycloak-egress
if ! docker network inspect "$network-config" >/dev/null 2>&1; then
  docker network create --config-only --subnet 172.31.250.0/29 \
    -o com.docker.network.bridge.name=br-kc-egress "$network-config"
fi
if ! docker network inspect "$network" >/dev/null 2>&1; then
  docker network create --driver bridge --scope swarm --config-from "$network-config" "$network"
fi

install -m 0755 "$here/homeserver-admin-guard.sh" /usr/local/libexec/apiary-homeserver-admin-guard
install -m 0644 "$here/apiary-homeserver-admin-guard.service" /etc/systemd/system/apiary-homeserver-admin-guard.service
systemctl daemon-reload
systemctl enable apiary-homeserver-admin-guard.service
# Reloads (applies in place) when it is running already.
systemctl reload-or-restart apiary-homeserver-admin-guard.service
/usr/local/libexec/apiary-homeserver-admin-guard status
