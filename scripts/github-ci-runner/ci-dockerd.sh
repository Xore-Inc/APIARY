#!/bin/sh
# dockerd for one CI account, started by dockerd-rootless.sh inside the account's
# namespaces (#5184). Docker picks published ports from this range of its own
# network namespace; without it every engine of the host starts at the same port
# and the second one to use it fails.
set -eu
netns=/proc/self/ns/net
[ ! -e "$ROOTLESSKIT_STATE_DIR/netns" ] || netns="$ROOTLESSKIT_STATE_DIR/netns"
nsenter -n"$netns" sysctl -w net.ipv4.ip_local_port_range="$CI_DOCKER_PORTS"
exec dockerd "$@"
