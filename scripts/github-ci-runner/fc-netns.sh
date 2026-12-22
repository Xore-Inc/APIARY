#!/usr/bin/env bash
# fc-netns.sh up|down|status -- #4460 runner pilot: the network namespace
# every pilot VM's Firecracker process runs in.
#
# The namespace has a loopback and nothing else: no veth, no bridge, no tap,
# no route. Its own nftables table (inet apiary_fc, inside the namespace)
# drops everything but loopback, as a second wall. The host's firewalld and
# Docker rules are not touched and firewalld is never reloaded. A VM's only
# channel out is its vsock to fcproxy.py.
set -euo pipefail
NS=apiary-fc
case "${1:-status}" in
  up)
    ip netns list | grep -qw "$NS" || ip netns add "$NS"
    ip -n "$NS" link set lo up
    ip netns exec "$NS" nft -f - <<'NFT'
table inet apiary_fc
delete table inet apiary_fc
table inet apiary_fc {
  chain input   { type filter hook input priority 0; policy drop; iif "lo" accept; }
  chain output  { type filter hook output priority 0; policy drop; oif "lo" accept; }
  chain forward { type filter hook forward priority 0; policy drop; }
}
NFT
    ;;
  down)
    ip netns del "$NS" 2>/dev/null || true
    ;;
  status)
    ip netns list | grep -w "$NS" || {
      echo "no namespace $NS"; exit 1
    }
    ip -n "$NS" -br link
    ip -n "$NS" route
    ip netns exec "$NS" nft list ruleset
    ;;
  *)
    echo "usage: $0 up|down|status" >&2; exit 2
    ;;
esac
