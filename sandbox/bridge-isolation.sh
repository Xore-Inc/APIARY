#!/usr/bin/env bash
# bridge-isolation.sh — host isolation for the Windows detonation bridges (#4048).
#
# The CAPE bridge (virbr-cape) and the Windows sandbox bridge (virbr-sandbox)
# get the same model as the Linux bridge (linux-isolation.sh, #4041/#4047):
#
#   * a raw-priority nft table per bridge that drops everything from the
#     bridge except the explicit allow list the design needs
#     (cape/cape-isolation.nft, windows/setup/windows-isolation.nft);
#   * strict rp_filter, no IPv4 forwarding and no IPv6 on the bridge
#     (90-apiary-sandbox-bridges.conf);
#   * firewalld's built-in DROP zone instead of `libvirt`, with rich rules for
#     exactly the same exceptions (DHCP; CAPE's result server);
#   * a libvirt network with no NAT/route <forward> and DNS off (the guest's
#     resolver is INetSim on an internal macvlan), and no NAT rule anywhere
#     for the subnet.
#
# Usage:
#   sudo bridge-isolation.sh apply  <cape|windows|ghosts>
#   sudo bridge-isolation.sh verify <cape|windows|ghosts> # PASS/FAIL per check, exit 1 on any FAIL
#   sudo bridge-isolation.sh pin-sysctl <cape|windows>
#   sudo bridge-isolation.sh counters <cape|windows>   # "<family> <chain> <packets>" per drop rule
#   sudo bridge-isolation.sh reset-counters <cape|windows>
#   sudo bridge-isolation.sh teardown <cape|windows>
#
# The CAPE machinery (capekvm.py) and the CAPE and Windows workers run
# `verify` before a guest boots and refuse when it fails. `verify` is
# read-only.

set -euo pipefail

[[ ${EUID} -eq 0 ]] || {
  echo "Run as root" >&2; exit 1
}
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=isolation-lib.sh
. "$script_dir/isolation-lib.sh"

action=${1:-}
profile=${2:-}

# Installed flat under /usr/local/libexec/honeypot-sandbox; in the repository
# the rule files live next to their sandbox.
rules_file() {
  local name=$1 sub=$2
  if [[ -r $script_dir/$name ]]; then
    printf '%s\n' "$script_dir/$name"
  else
    printf '%s\n' "$script_dir/$sub/$name"
  fi
}

case $profile in
  cape)
    bridge=virbr-cape
    network=cape
    subnet=10.40.50.0/24
    host_cidr=10.40.50.1/24
    host_ip=10.40.50.1
    table=honeypot_cape_sandbox
    rules=$(rules_file cape-isolation.nft cape)
    # Host sockets a guest may reach on the bridge address: none bound to it
    # except CAPE's result server. DHCP binds the wildcard address.
    allowed_listeners='tcp:2042'
    rich_rules=(
      'rule family="ipv4" source address="10.40.50.50" destination address="10.40.50.1" port port="2042" protocol="tcp" accept'
    )
    # Host DHCP for the CAPE guest was dropped in #4049 (cape-dhcp.pl says why);
    # these must not linger in the zone.
    stale_rules=(
      'rule family="ipv4" source address="10.40.50.0/24" destination address="10.40.50.1" port port="67" protocol="udp" accept'
      'rule family="ipv4" source address="10.40.50.0/24" destination address="255.255.255.255" port port="67" protocol="udp" accept'
    )
    ;;
  windows)
    bridge=virbr-sandbox
    network=sandbox
    subnet=10.10.10.0/24
    host_cidr=10.10.10.254/24
    host_ip=10.10.10.254
    table=honeypot_windows_sandbox
    rules=$(rules_file windows-isolation.nft windows/setup)
    allowed_listeners=''
    # #4051: the guest's DHCP is a container on the bridge (windows-gateway.compose.yml);
    # the host accepts nothing from virbr-sandbox, so no rich rule is needed.
    rich_rules=()
    stale_rules=(
      'rule family="ipv4" source address="0.0.0.0" port port="67" protocol="udp" accept'
      'rule family="ipv4" source address="10.10.10.0/24" destination address="10.10.10.254" port port="67" protocol="udp" accept'
      'rule family="ipv4" source address="10.10.10.0/24" destination address="255.255.255.255" port port="67" protocol="udp" accept'
    )
    ;;
  ghosts)
    # #4102 phase 3: GHOSTS keeps its internet, through the guarded gateway
    # (netgw.py profile ghosts) instead of the old open NAT.
    bridge=virbr-ghosts
    network=ghosts
    subnet=10.20.30.0/24
    host_cidr=10.20.30.1/24
    host_ip=10.20.30.1
    table=honeypot_ghosts_sandbox
    rules=$(rules_file ghosts-isolation.nft ghosts)
    # The GHOSTS API is published on the bridge address (docker-proxy binds it).
    allowed_listeners='tcp:5000'
    rich_rules=()
    stale_rules=()
    ;;
  *)
    echo "Usage: $0 <apply|verify|pin-sysctl|counters|reset-counters|teardown> <cape|windows|ghosts>" >&2
    exit 2
    ;;
esac

# The live table with counter values removed, for comparison.
normalized() {
  sed -E 's/counter packets [0-9]+ bytes [0-9]+/counter/; s/[[:space:]]+$//'
}

# What the repo file looks like once nft has parsed it, rendered in a
# throwaway network namespace so nothing on the host changes.
expected_tables() {
  # shellcheck disable=SC2016 # expanded by the inner bash, from its arguments
  unshare --net bash -c '
    nft -f "$1" >/dev/null &&
    nft list table inet "$2" && nft list table arp "$2"
  ' _ "$rules" "$table" | normalized
}

apply() {
  [[ -r $rules ]] || {
    echo "missing $rules" >&2; exit 1
  }
  # Checked in an empty network namespace: `nft -c` against the live ruleset
  # rejects a file whose chain declaration differs from the loaded table,
  # which is exactly what an update does.
  unshare --net nft -c -f "$rules"
  nft delete table inet "$table" 2>/dev/null || true
  nft delete table arp "$table" 2>/dev/null || true
  nft -f "$rules"
  echo "applied: inet/arp $table on $bridge"
  pin_bridge_sysctl "$bridge" || echo "warning: could not pin $bridge sysctls; verify will fail" >&2
  # Runtime and permanent, never a reload (the runtime and permanent firewalld
  # configs on this host differ; a reload would change unrelated rules).
  if firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd -q --zone="$SANDBOX_FIREWALLD_ZONE" --change-interface="$bridge" || true
    firewall-cmd -q --zone="$SANDBOX_FIREWALLD_ZONE" --remove-forward || true
    firewall-cmd -q --permanent --zone="$SANDBOX_FIREWALLD_ZONE" --remove-forward || true
    local rule
    for rule in "${stale_rules[@]}"; do
      firewall-cmd -q --zone="$SANDBOX_FIREWALLD_ZONE" --remove-rich-rule="$rule" 2>/dev/null || true
      firewall-cmd -q --permanent --zone="$SANDBOX_FIREWALLD_ZONE" --remove-rich-rule="$rule" 2>/dev/null || true
    done
    for rule in "${rich_rules[@]}"; do
      firewall-cmd -q --zone="$SANDBOX_FIREWALLD_ZONE" --query-rich-rule="$rule" ||
        firewall-cmd -q --zone="$SANDBOX_FIREWALLD_ZONE" --add-rich-rule="$rule"
      firewall-cmd -q --permanent --zone="$SANDBOX_FIREWALLD_ZONE" --query-rich-rule="$rule" ||
        firewall-cmd -q --permanent --zone="$SANDBOX_FIREWALLD_ZONE" --add-rich-rule="$rule"
    done
  fi
}

teardown() {
  nft delete table inet "$table" 2>/dev/null || true
  nft delete table arp "$table" 2>/dev/null || true
  echo "removed: inet/arp $table"
}

verify() {
  local ok=0 live expected
  live=$({ nft list table inet "$table" 2>/dev/null && nft list table arp "$table" 2>/dev/null; } | normalized || true)
  expected=$(expected_tables 2>/dev/null || true)
  if [[ -z $expected ]]; then
    echo "FAIL: $rules renders (nft could not parse it)"
    ok=1
  elif [[ $live == "$expected" ]]; then
    echo "PASS: inet/arp $table on $bridge match $(basename "$rules") exactly"
  else
    echo "FAIL: inet/arp $table on $bridge match $(basename "$rules") exactly"
    diff <(printf '%s\n' "$expected") <(printf '%s\n' "$live") | sed -n '1,8s/^/#   /p'
    ok=1
  fi

  check_bridge_sysctl "$bridge" || ok=1
  check_bridge_zone "$bridge" || ok=1
  local rule
  for rule in "${rich_rules[@]}"; do
    if firewall-cmd -q --zone="$SANDBOX_FIREWALLD_ZONE" --query-rich-rule="$rule" 2>/dev/null; then
      echo "PASS: zone $SANDBOX_FIREWALLD_ZONE allows: $rule"
    else
      echo "FAIL: zone $SANDBOX_FIREWALLD_ZONE allows: $rule"
      ok=1
    fi
  done
  for rule in "${stale_rules[@]}"; do
    if firewall-cmd -q --zone="$SANDBOX_FIREWALLD_ZONE" --query-rich-rule="$rule" 2>/dev/null; then
      echo "FAIL: zone $SANDBOX_FIREWALLD_ZONE no longer allows: $rule"
      ok=1
    fi
  done
  check_libvirt_network "$network" || ok=1
  local xml
  xml=$(virsh net-dumpxml "$network" 2>/dev/null || true)
  if [[ $profile == cape || $profile == ghosts || $profile == windows ]]; then
    if grep -q "<dhcp" <<<"$xml"; then
      echo "FAIL: $network runs no DHCP on the host (the guest's DHCP is a container on the bridge)"
      ok=1
    else
      echo "PASS: $network runs no DHCP on the host (the guest's DHCP is a container on the bridge)"
    fi
  fi
  if grep -q "<dns enable='no'" <<<"$xml"; then
    echo "PASS: $network runs no DNS on the host (resolver is INetSim)"
  else
    echo "FAIL: $network runs no DNS on the host (resolver is INetSim)"
    ok=1
  fi
  check_no_nat "$bridge" "$subnet" || ok=1

  local addrs
  addrs=$(ip -o -4 addr show dev "$bridge" 2>/dev/null | awk '{print $4}' | sort | tr '\n' ' ')
  if [[ $addrs == "$host_cidr " ]]; then
    echo "PASS: $bridge carries only $host_cidr on the host"
  else
    echo "FAIL: $bridge carries only $host_cidr on the host (has ${addrs:-none})"
    ok=1
  fi
  local bound bad=''
  bound=$(ss -Hlntu 2>/dev/null | awk -v ip="$host_ip" '{n = split($5, a, ":"); if (a[1] == ip) print $1 ":" a[n]}' | sort -u)
  for listener in $bound; do
    [[ " $allowed_listeners " == *" $listener "* ]] || bad+="$listener "
  done
  if [[ -z $bad ]]; then
    echo "PASS: only the allowed host sockets are bound to $host_ip (${allowed_listeners:-none})"
  else
    echo "FAIL: only the allowed host sockets are bound to $host_ip (also: $bad)"
    ok=1
  fi
  return $ok
}

case $action in
  apply) apply ;;
  verify) verify ;;
  pin-sysctl) pin_bridge_sysctl "$bridge" ;;
  counters)
    table_drop_counters inet "$table"
    table_drop_counters arp "$table"
    ;;
  reset-counters)
    nft reset rules table inet "$table" >/dev/null # inline counters: "reset counters" only zeroes named counter objects
    nft reset rules table arp "$table" >/dev/null  # inline counters: "reset counters" only zeroes named counter objects
    echo "reset: inet/arp $table counters"
    ;;
  teardown) teardown ;;
  *)
    echo "Usage: $0 <apply|verify|pin-sysctl|counters|reset-counters|teardown> <cape|windows|ghosts>" >&2; exit 2
    ;;
esac
