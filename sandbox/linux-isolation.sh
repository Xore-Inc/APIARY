#!/usr/bin/env bash
# linux-isolation.sh — host egress-deny for the Linux detonation bridge (#4041,
# hardened in #4047).
#
# Loads linux-isolation.nft: the host drops everything that arrives on
# virbr-hpsbx (input, forward, ARP). See that file for why. `verify` also
# checks the layers around the table (isolation-lib.sh): strict rp_filter,
# no IPv4 forwarding and no IPv6 on the bridge, firewalld's drop zone, and a
# libvirt network with no <forward> and no host address.
#
# Idempotent the same way forensic-egress-network.sh is: delete the tables and
# load them again. Only these two tables are touched; no other ruleset is
# flushed or edited.
#
# Usage:
#   sudo linux-isolation.sh apply              # load the tables, pin the bridge sysctls, set the zone
#   sudo linux-isolation.sh verify             # isolated mode: PASS/FAIL per check, exit 1 on any FAIL
#   sudo linux-isolation.sh verify-controlled  # controlled forensic egress mode (#4047): its own gate
#   sudo linux-isolation.sh pin-sysctl         # re-apply 90-apiary-sandbox-bridges.conf to the bridge
#   sudo linux-isolation.sh counters           # "<family> <chain> <packets>" per counted drop rule
#   sudo linux-isolation.sh reset-counters     # zero the counters after a reviewed alert
#   sudo linux-isolation.sh teardown           # remove the tables
#
# run-linux-sample.sh calls pin-sysctl and then verify (or verify-controlled)
# before it boots a guest, and refuses to start the guest when it fails.

set -euo pipefail

[[ ${EUID} -eq 0 ]] || {
  echo "Run as root" >&2; exit 1
}
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
rules="$script_dir/linux-isolation.nft"
bridge=virbr-hpsbx
table=honeypot_linux_sandbox
network=honeypot-sandbox
# shellcheck source=isolation-lib.sh
. "$script_dir/isolation-lib.sh"

apply() {
  [[ -r $rules ]] || {
    echo "missing $rules" >&2; exit 1
  }
  nft -c -f "$rules"
  nft delete table inet "$table" 2>/dev/null || true
  nft delete table arp "$table" 2>/dev/null || true
  nft -f "$rules"
  echo "applied: inet/arp $table drop everything arriving on $bridge"
  pin_bridge_sysctl "$bridge" || echo "warning: could not pin $bridge sysctls; verify will fail" >&2
  # Runtime zone and no intra-zone forwarding. The libvirt network XML names
  # the zone too, so libvirt puts the bridge back there at every net-start.
  # No firewalld reload: the permanent and runtime configs on this host
  # differ, and a reload would change unrelated rules.
  if firewall-cmd --state >/dev/null 2>&1; then
    firewall-cmd -q --zone="$SANDBOX_FIREWALLD_ZONE" --change-interface="$bridge" || true
    firewall-cmd -q --zone="$SANDBOX_FIREWALLD_ZONE" --remove-forward || true
  fi
}

teardown() {
  nft delete table inet "$table" 2>/dev/null || true
  nft delete table arp "$table" 2>/dev/null || true
  echo "removed: inet/arp $table"
}

verify() {
  local mode=${1:-isolated} ok=1 input forward arp_input
  # One chain at a time: a range over the whole table would stop at the `}`
  # of the port set. nft prints priority -300 as "raw".
  input=$(nft list chain inet "$table" input 2>/dev/null || true)
  forward=$(nft list chain inet "$table" forward 2>/dev/null || true)
  arp_input=$(nft list chain arp "$table" input 2>/dev/null || true)
  check() {
    if grep -qE -- "$1" <<<"$2"; then
      echo "PASS: $3"
    else
      echo "FAIL: $3"
      ok=0
    fi
  }
  local drop_in="iifname \"$bridge\" counter packets [0-9]+ bytes [0-9]+ drop"
  local drop_out="oifname \"$bridge\" counter packets [0-9]+ bytes [0-9]+ drop"
  check "hook input priority (raw|-300); policy accept;" "$input" "inet input chain at priority -300"
  check "^[[:space:]]*$drop_in\$" "$input" "input drops everything from $bridge"
  check "hook forward priority (raw|-300); policy accept;" "$forward" "inet forward chain at priority -300"
  check "^[[:space:]]*$drop_in\$" "$forward" "forward drops everything from $bridge"
  check "^[[:space:]]*$drop_out\$" "$forward" "forward drops everything to $bridge"
  check "hook input priority (raw|-300); policy accept;" "$arp_input" "arp input chain at priority -300"
  check "^[[:space:]]*$drop_in\$" "$arp_input" "host answers no ARP on $bridge"

  check_bridge_sysctl "$bridge" || ok=0
  check_bridge_zone "$bridge" || ok=0
  check_libvirt_network "$network" || ok=0
  # Captured first: under pipefail, `virsh | grep -q` exits on SIGPIPE when
  # grep matches early, which would turn a FAIL into a PASS.
  local netxml
  netxml=$(virsh net-dumpxml "$network" 2>/dev/null || true)
  if grep -q '<ip ' <<<"$netxml"; then
    echo "FAIL: $network has no host address"
    ok=0
  else
    echo "PASS: $network has no host address"
  fi
  check_no_nat "$bridge" 198.18.0.0/24 || ok=0

  local addrs
  addrs=$(ip -o -4 addr show dev "$bridge" 2>/dev/null | awk '{print $4}' | sort | tr '\n' ' ')
  if [[ $mode == isolated ]]; then
    # In isolated mode the bridge carries no host address at all. 198.18.0.1
    # on the host means controlled forensic egress is up, which has its own
    # gate (verify-controlled) and is not what this check approves.
    if [[ -z ${addrs// /} ]]; then
      echo "PASS: $bridge carries no IPv4 address on the host"
    else
      echo "FAIL: $bridge carries no IPv4 address on the host (has $addrs)"
      ok=0
    fi
  else
    verify_controlled_layers "$addrs" || ok=0
  fi
  [[ $ok -eq 1 ]]
}

# Controlled forensic egress (forensic-egress-network.sh, #4047). The guest
# reaches real DNS and an allowlisted proxy on 198.18.0.1, on the host, and
# nothing else. Before #4047 this mode skipped the isolation gate entirely.
# Every layer of the isolated gate still applies (the inet table's only
# returns are for 198.18.0.1 dns/3128); on top of that the egress table,
# the one host address and the two allowlisted listeners must be exactly
# what the design says.
verify_controlled_layers() {
  local addrs=$1 ok=0 egress listeners
  if [[ $addrs == "198.18.0.1/24 " ]]; then
    echo "PASS: $bridge carries exactly 198.18.0.1/24 (controlled egress)"
  else
    echo "FAIL: $bridge carries exactly 198.18.0.1/24 (controlled egress; has ${addrs:-none})"
    ok=1
  fi
  egress=$(nft list table inet honeypot_sandbox_egress 2>/dev/null || true)
  local want
  for want in \
    'iifname "virbr-hpsbx" udp dport 53 accept' \
    'iifname "virbr-hpsbx" tcp dport \{ 53, 3128 \} accept' \
    'iifname "virbr-hpsbx" counter packets [0-9]+ bytes [0-9]+ reject with icmpx admin-prohibited' \
    'oifname "virbr-hpsbx" counter packets [0-9]+ bytes [0-9]+ reject with icmpx admin-prohibited'; do
    if grep -qE -- "$want" <<<"$egress"; then
      echo "PASS: egress table: ${want//\\/}"
    else
      echo "FAIL: egress table: ${want//\\/}"
      ok=1
    fi
  done
  # Rule lines end in "accept"; the chain headers end in "policy accept;".
  if [[ $(grep -cE ' accept$' <<<"$egress") -eq 2 ]]; then
    echo "PASS: egress table accepts nothing but DNS and the proxy"
  else
    echo "FAIL: egress table accepts nothing but DNS and the proxy"
    ok=1
  fi
  local unit
  for unit in honeypot-sandbox-egress-dns.service honeypot-sandbox-egress-proxy.service; do
    if systemctl is-active --quiet "$unit"; then
      echo "PASS: $unit is active"
    else
      echo "FAIL: $unit is active"
      ok=1
    fi
  done
  # Every listener on 198.18.0.1 must be DNS or the proxy, and neither may
  # listen anywhere else a guest could reach.
  listeners=$(ss -Hlntu 2>/dev/null | awk '{print $1, $5}')
  if grep -E ' 198\.18\.0\.1:' <<<"$listeners" | grep -vqE ' 198\.18\.0\.1:(53|3128)$'; then
    echo "FAIL: only DNS and the proxy listen on 198.18.0.1"
    ok=1
  else
    echo "PASS: only DNS and the proxy listen on 198.18.0.1"
  fi
  if grep -E ' (0\.0\.0\.0|\*|\[::\]):3128$' <<<"$listeners" | grep -q .; then
    echo "FAIL: the proxy is bound to 198.18.0.1 only"
    ok=1
  else
    echo "PASS: the proxy is bound to 198.18.0.1 only"
  fi
  local list
  for list in /etc/honeypot-sandbox/allowed-domains-read.txt /etc/honeypot-sandbox/allowed-domains-write.txt; do
    if [[ -r $list ]] && ! grep -vE '^\s*(#|$)' "$list" | grep -E '^\.?\*?\.?$|^\*' >/dev/null; then
      echo "PASS: $list has no catch-all entry"
    else
      echo "FAIL: $list exists and has no catch-all entry"
      ok=1
    fi
  done
  return $ok
}

counters() {
  table_drop_counters inet "$table"
  table_drop_counters arp "$table"
}

reset_counters() {
  nft reset rules table inet "$table" >/dev/null # inline counters: "reset counters" only zeroes named counter objects
  nft reset rules table arp "$table" >/dev/null  # inline counters: "reset counters" only zeroes named counter objects
  echo "reset: inet/arp $table counters"
}

case "${1:-}" in
  apply) apply ;;
  verify) verify isolated ;;
  verify-controlled) verify controlled ;;
  pin-sysctl) pin_bridge_sysctl "$bridge" ;;
  counters) counters ;;
  reset-counters) reset_counters ;;
  teardown) teardown ;;
  *)
    echo "Usage: $0 <apply|verify|verify-controlled|pin-sysctl|counters|reset-counters|teardown>" >&2; exit 2
    ;;
esac
