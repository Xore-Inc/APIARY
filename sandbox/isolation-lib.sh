# shellcheck shell=bash
# isolation-lib.sh — checks shared by every detonation bridge gate (#4047).
#
# Sourced, never executed, by linux-isolation.sh (virbr-hpsbx) and
# bridge-isolation.sh (virbr-cape, virbr-sandbox). Each function prints one
# PASS/FAIL line and returns non-zero on FAIL, so a caller can count failures
# and refuse to boot a guest. Nothing here changes host state except
# pin_bridge_sysctl, which re-applies APIARY's own sysctl drop-in.
#
# Layers, from the outside in, and why each is checked rather than assumed:
#   1. A raw-priority nft table per bridge (the primary barrier).
#   2. Kernel settings on the bridge: strict rp_filter, no IPv4 forwarding,
#      IPv6 off. Pinned by 90-apiary-sandbox-bridges.conf (udev applies it
#      when the bridge appears; pin_bridge_sysctl re-applies it, because the
#      first write of net.ipv4.ip_forward=1 after a bridge exists, by Docker
#      or by a NAT libvirt network, resets every interface's forwarding to 1).
#   3. firewalld's built-in `drop` zone (target DROP) instead of the
#      permissive `libvirt` zone, so firewalld no longer offers ssh, dns or
#      dhcp to a guest if layer 1 were ever missing.

SANDBOX_SYSCTL_DROPIN=/etc/sysctl.d/90-apiary-sandbox-bridges.conf
SANDBOX_FIREWALLD_ZONE=drop

# Re-applies the drop-in's keys for one bridge. systemd-sysctl reads every
# sysctl.d file and writes only the keys under the given prefixes.
pin_bridge_sysctl() {
  local bridge=$1
  [[ -r $SANDBOX_SYSCTL_DROPIN ]] || {
    echo "missing $SANDBOX_SYSCTL_DROPIN" >&2; return 1
  }
  [[ -d /proc/sys/net/ipv4/conf/$bridge ]] || return 0
  /usr/lib/systemd/systemd-sysctl \
    --prefix="/net/ipv4/conf/$bridge" --prefix="/net/ipv6/conf/$bridge"
}

# Effective reverse-path filtering is max(all, interface); forwarding and
# IPv6 are per interface.
check_bridge_sysctl() {
  local bridge=$1 ok=0 rp all fwd v6
  if [[ ! -d /proc/sys/net/ipv4/conf/$bridge ]]; then
    echo "FAIL: $bridge exists (kernel settings cannot be checked)"
    return 1
  fi
  rp=$(cat "/proc/sys/net/ipv4/conf/$bridge/rp_filter")
  all=$(cat /proc/sys/net/ipv4/conf/all/rp_filter)
  fwd=$(cat "/proc/sys/net/ipv4/conf/$bridge/forwarding")
  v6=$(cat "/proc/sys/net/ipv6/conf/$bridge/disable_ipv6" 2>/dev/null || echo 1)
  if [[ $rp == 1 || ($all == 1 && $rp != 2) ]]; then
    echo "PASS: strict rp_filter on $bridge (interface $rp, all $all)"
  else
    echo "FAIL: strict rp_filter on $bridge (interface $rp, all $all)"
    ok=1
  fi
  if [[ $fwd == 0 ]]; then
    echo "PASS: IPv4 forwarding off on $bridge"
  else
    echo "FAIL: IPv4 forwarding off on $bridge (is $fwd)"
    ok=1
  fi
  if [[ $v6 == 1 ]]; then
    echo "PASS: IPv6 disabled on $bridge"
  else
    echo "FAIL: IPv6 disabled on $bridge"
    ok=1
  fi
  return $ok
}

# The bridge must sit in firewalld's DROP zone, and that zone must not forward
# between its own interfaces (firewalld enables intra-zone forwarding in
# `drop` by default). Fails closed when firewalld cannot be asked.
check_bridge_zone() {
  local bridge=$1 zone forward
  zone=$(firewall-cmd --get-zone-of-interface="$bridge" 2>/dev/null || true)
  if [[ $zone == "$SANDBOX_FIREWALLD_ZONE" ]]; then
    echo "PASS: $bridge is in firewalld zone $SANDBOX_FIREWALLD_ZONE"
  else
    echo "FAIL: $bridge is in firewalld zone $SANDBOX_FIREWALLD_ZONE (is ${zone:-none or firewalld not answering})"
    return 1
  fi
  forward=$(firewall-cmd --zone="$SANDBOX_FIREWALLD_ZONE" --query-forward 2>/dev/null || true)
  if [[ $forward == no ]]; then
    echo "PASS: firewalld zone $SANDBOX_FIREWALLD_ZONE does not forward between its interfaces"
  else
    echo "FAIL: firewalld zone $SANDBOX_FIREWALLD_ZONE does not forward between its interfaces (query-forward: ${forward:-no answer})"
    return 1
  fi
}

# The libvirt network must have no NAT/route <forward> and name the drop zone.
check_libvirt_network() {
  local network=$1 xml ok=0
  xml=$(virsh net-dumpxml "$network" 2>/dev/null || true)
  if [[ -z $xml ]]; then
    echo "FAIL: libvirt network $network is defined"
    return 1
  fi
  if grep -qE "<forward( |>)" <<<"$xml" && ! grep -q "<forward mode='none'" <<<"$xml"; then
    echo "FAIL: $network has no NAT or routed <forward>"
    ok=1
  else
    echo "PASS: $network has no NAT or routed <forward>"
  fi
  if grep -q "zone='$SANDBOX_FIREWALLD_ZONE'" <<<"$xml"; then
    echo "PASS: $network puts its bridge in zone $SANDBOX_FIREWALLD_ZONE"
  else
    echo "FAIL: $network puts its bridge in zone $SANDBOX_FIREWALLD_ZONE"
    ok=1
  fi
  return $ok
}

# No masquerade/SNAT rule anywhere may match the bridge's subnet or name.
check_no_nat() {
  local bridge=$1 subnet=$2 hits
  hits=$(nft list ruleset 2>/dev/null | grep -E 'masquerade|snat' | grep -E -- "$bridge|${subnet//./\\.}" || true)
  if [[ -z $hits ]]; then
    echo "PASS: no masquerade or SNAT rule matches $bridge or $subnet"
  else
    echo "FAIL: no masquerade or SNAT rule matches $bridge or $subnet: $(head -n 1 <<<"$hits" | tr -s ' ')"
    return 1
  fi
}

# Packets the table dropped, by chain, from `nft -j`. Prints
# "<family> <chain> <packets>" for every counted drop rule in the table.
table_drop_counters() {
  local family=$1 table=$2
  nft -j list table "$family" "$table" 2>/dev/null | python3 -c '
import json, sys
try:
    doc = json.load(sys.stdin)
except ValueError:
    sys.exit(0)
for item in doc.get("nftables", []):
    rule = item.get("rule")
    if not rule:
        continue
    exprs = rule.get("expr", [])
    if not any("drop" in e for e in exprs):
        continue
    for e in exprs:
        if "counter" in e:
            print(rule["family"], rule["chain"], e["counter"].get("packets", 0))
'
}

# Installer helper (not a check): (re)define a libvirt network from the repo
# XML and restart it so the running bridge picks up the change (#4047, #4048).
# Restarts only when nothing is attached to the bridge (no guest port, no
# macvlan or other upper device), so it can never cut a running detonation
# or INetSim; otherwise it says so and the new definition applies at the next
# net-start. The repo XML has no UUID; libvirt refuses to redefine an existing
# network without its own, so the live one is carried over.
redefine_idle_network() {
  local network=$1 xml=$2 bridge=$3 uuid staged
  staged=$(mktemp)
  uuid=$(virsh net-uuid "$network" 2>/dev/null || true)
  if [[ -n $uuid ]] && ! grep -q '<uuid>' "$xml"; then
    sed "0,/<\/name>/s//<\/name>\n  <uuid>$uuid<\/uuid>/" "$xml" >"$staged"
  else
    cp "$xml" "$staged"
  fi
  virsh net-define "$staged" >/dev/null
  rm -f -- "$staged"
  virsh net-autostart "$network" >/dev/null
  # Captured first: under pipefail, `virsh | grep -q` can fail on SIGPIPE.
  local info
  info=$(virsh net-info "$network" 2>/dev/null || true)
  if ! grep -qE '^Active:[[:space:]]+yes' <<<"$info"; then
    virsh net-start "$network" >/dev/null
    echo "started libvirt network $network"
    return 0
  fi
  # A macvlan whose container lives in another network namespace does not show
  # up under upper_*, so Docker macvlan networks on this parent count too
  # (restarting the bridge would orphan e.g. the CAPE INetSim, #4049).
  local docker_children=0 net
  if command -v docker >/dev/null 2>&1; then
    for net in $(docker network ls -q --filter driver=macvlan 2>/dev/null); do
      [[ $(docker network inspect -f '{{index .Options "parent"}}' "$net" 2>/dev/null) == "$bridge" ]] || continue
      docker_children=$((docker_children + $(docker network inspect -f '{{len .Containers}}' "$net" 2>/dev/null || echo 0)))
    done
  fi
  if [[ -n $(ls -A "/sys/class/net/$bridge/brif" 2>/dev/null) ]] ||
    compgen -G "/sys/class/net/$bridge/upper_*" >/dev/null || ((docker_children > 0)); then
    echo "libvirt network $network has attached devices; the new definition applies at its next restart" >&2
    return 0
  fi
  virsh net-destroy "$network" >/dev/null
  virsh net-start "$network" >/dev/null
  echo "restarted idle libvirt network $network with the new definition"
}
