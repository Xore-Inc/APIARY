#!/usr/bin/env bash
# linux-isolation.sh — host egress-deny for the Linux detonation bridge (#4041).
#
# Loads linux-isolation.nft: the host drops everything that arrives on
# virbr-hpsbx (input, forward, ARP). See that file for why.
#
# Idempotent the same way forensic-egress-network.sh is: delete the tables and
# load them again. Only these two tables are touched; no other ruleset is
# flushed or edited.
#
# Usage:
#   sudo linux-isolation.sh apply     # load (or reload) the tables
#   sudo linux-isolation.sh verify    # PASS/FAIL per rule, exit 1 on any FAIL
#   sudo linux-isolation.sh teardown  # remove the tables
#
# run-linux-sample.sh calls `verify` before it boots a guest in isolated mode
# and refuses to start the guest when it fails.

set -euo pipefail

[[ ${EUID} -eq 0 ]] || { echo "Run as root" >&2; exit 1; }
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
rules="$script_dir/linux-isolation.nft"
bridge=virbr-hpsbx
table=honeypot_linux_sandbox

apply() {
  [[ -r $rules ]] || { echo "missing $rules" >&2; exit 1; }
  nft -c -f "$rules"
  nft delete table inet "$table" 2>/dev/null || true
  nft delete table arp "$table" 2>/dev/null || true
  nft -f "$rules"
  echo "applied: inet/arp $table drop everything arriving on $bridge"
}

teardown() {
  nft delete table inet "$table" 2>/dev/null || true
  nft delete table arp "$table" 2>/dev/null || true
  echo "removed: inet/arp $table"
}

verify() {
  local ok=1 input forward arp_input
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

  local xml
  xml=$(virsh net-dumpxml honeypot-sandbox 2>/dev/null || true)
  if [[ -z $xml ]]; then
    echo "FAIL: libvirt network honeypot-sandbox is defined"
    ok=0
  else
    if grep -q '<forward' <<<"$xml"; then echo "FAIL: honeypot-sandbox has no <forward>"; ok=0; else echo "PASS: honeypot-sandbox has no <forward>"; fi
    if grep -q '<ip ' <<<"$xml"; then echo "FAIL: honeypot-sandbox has no host address"; ok=0; else echo "PASS: honeypot-sandbox has no host address"; fi
  fi
  # In isolated mode the bridge carries no host address at all. 198.18.0.1 on
  # the host means controlled forensic egress is up, which is a separate,
  # deliberate mode and not what this check approves.
  if ip -o addr show dev "$bridge" 2>/dev/null | grep -q ' inet'; then
    echo "FAIL: $bridge carries no IPv4 address on the host"
    ok=0
  else
    echo "PASS: $bridge carries no IPv4 address on the host"
  fi
  [[ $ok -eq 1 ]]
}

case "${1:-}" in
  apply) apply ;;
  verify) verify ;;
  teardown) teardown ;;
  *) echo "Usage: $0 <apply|verify|teardown>" >&2; exit 2 ;;
esac
