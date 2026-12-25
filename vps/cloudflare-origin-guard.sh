#!/bin/sh
# cloudflare-origin-guard.sh: only Cloudflare may open the VPS web origin (#4189).
#
# Traefik publishes 80 and 443 through Docker. Docker DNATs those flows and
# filters them in FORWARD, so firewalld's input-zone rules (443 from
# Cloudflare's ranges only, no 80 rule at all) never see them: before this
# guard any address on the internet could reach the origin directly, skip
# Cloudflare's WAF and rate rules, and send a forged CF-Connecting-IP.
# DOCKER-USER is the chain Docker evaluates first for published ports, so the
# filter goes there (same approach as ops/firewall/home-swarm-host-guard.sh on
# the homeserver).
#
# Binding the published ports to a narrower address is not an option: Cloudflare
# connects to the VPS's public address, the same one an attacker uses.
#
# Scope:
# - Only NEW flows that entered on the public interface (PUBLIC_IF, default the
#   interface of the default route) and that Docker's publish DNAT rewrote
#   (--ctstate DNAT) to one of GUARD_PORTS (default 80 443, the original
#   destination port) are dropped, unless the source is in the Cloudflare list.
# - WireGuard (wg0), the Docker bridges, loopback and the VPS itself are not on
#   the public interface and pass. portbridge runs with network_mode: host, so
#   its decoy ports are INPUT traffic and never reach DOCKER-USER. The game
#   ports 25565/tcp and 27015/udp were retired in #4219 and are no longer
#   published, so they are not in GUARD_PORTS.
# - IPv4 only: Docker publishes these ports on 0.0.0.0 only (no IPv6 bridge),
#   so there is no IPv6 path to guard.
# - A connection to 80 or 443 from anywhere else does not reach Traefik at all:
#   a second chain, in the nat table before Docker's, hands it to the token
#   edge (DIRECT_PORTS, swarm/stacks/token-edge, #4861), which answers the DNS
#   token names and nothing else. The drop rules stay behind it, for the time
#   when Docker has put its own jump first or the second chain is missing.
# - The token edge's own ports take only connections handed over that way. A
#   third chain, in INPUT, refuses a visitor who calls them directly, as
#   firewalld refuses any other closed port.
#
# The chain is replaced in one iptables-restore transaction, so a refresh never
# leaves a window without the filter.
#
# Usage (root):
#   cloudflare-origin-guard.sh apply [LIST]   install or replace the chain from
#                                             LIST (default the last good list)
#   cloudflare-origin-guard.sh refresh        fetch Cloudflare's current list,
#                                             validate it, keep it as the last
#                                             good list, apply it
#   cloudflare-origin-guard.sh render LIST    print the iptables-restore input
#   cloudflare-origin-guard.sh rollback       remove the chains and their jumps
#   cloudflare-origin-guard.sh status
set -eu

chain=APIARY-CF-ORIGIN
direct_chain=APIARY-CF-DIRECT
input_chain=APIARY-CF-EDGE
# public port:port of the token edge
direct_ports=${DIRECT_PORTS:-80:18480 443:18443}
list_file=${CF_LIST_FILE:-/etc/apiary/cloudflare-ips-v4.txt}
url=${CF_LIST_URL:-https://www.cloudflare.com/ips-v4}
ports=${GUARD_PORTS:-80 443}
# Cloudflare has published 14 to 15 IPv4 ranges for years. A fetch outside
# this band is a broken response, not a real change, and is never applied.
min_ranges=${CF_MIN_RANGES:-10}
max_ranges=${CF_MAX_RANGES:-64}

usage() {
  echo 'usage: cloudflare-origin-guard.sh apply [LIST]|refresh|render LIST|rollback|status' >&2; exit 2
}

public_if() {
  if [ -n "${PUBLIC_IF:-}" ]; then
    printf '%s\n' "$PUBLIC_IF"
    return
  fi
  ip -4 route show default | awk '{for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit }}'
}

# Print the list's CIDRs, one per line, or fail on any malformed row.
read_list() {
  list_path=$1
  count=0
  while read -r cidr extra; do
    case "$cidr" in '' | '#'*) continue ;; esac
    if [ -n "${extra:-}" ] || ! printf '%s\n' "$cidr" |
      grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}/([0-9]|[12][0-9]|3[0-2])$'; then
      echo "invalid CIDR row: $cidr" >&2
      return 1
    fi
    IFS=./ read -r o1 o2 o3 o4 prefix <<EOF_CIDR
$cidr
EOF_CIDR
    for octet in "$o1" "$o2" "$o3" "$o4"; do
      if [ "$octet" -gt 255 ]; then
        echo "invalid CIDR row: $cidr" >&2
        return 1
      fi
    done
    # 0.0.0.0/0 or any very short prefix would let everyone in.
    if [ "$prefix" -lt 8 ]; then
      echo "refusing a prefix shorter than /8: $cidr" >&2
      return 1
    fi
    printf '%s\n' "$cidr"
    count=$((count + 1))
  done <"$list_path"
  if [ "$count" -lt "$min_ranges" ] || [ "$count" -gt "$max_ranges" ]; then
    echo "list has $count ranges, expected $min_ranges to $max_ranges" >&2
    return 1
  fi
}

render() {
  cidrs=$(read_list "$1")
  iface=$(public_if)
  [ -n "$iface" ] || {
    echo 'cannot determine the public interface; set PUBLIC_IF' >&2; exit 1
  }
  for port in $ports; do
    case "$port" in '' | *[!0-9]*)
      echo "invalid port: $port" >&2; exit 2
      ;;
    esac
  done
  for pair in $direct_ports; do
    if ! printf '%s\n' "$pair" | grep -Eq '^[0-9]{1,5}:[0-9]{1,5}$'; then
      echo "invalid port pair: $pair" >&2; exit 2
    fi
  done
  checksum=$({
    printf '%s\n' "$cidrs"
    echo "$iface|$ports|$direct_ports"
  } | sha256sum | cut -c1-12)
  echo '*filter'
  # Declaring the chain in a --noflush restore empties it, so the new rules
  # replace the old ones inside the same transaction.
  echo ":$chain - [0:0]"
  echo "-A $chain -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN"
  echo "-A $chain ! -i $iface -j RETURN"
  printf '%s\n' "$cidrs" | while read -r cidr; do
    echo "-A $chain -s $cidr -j RETURN"
  done
  for port in $ports; do
    echo "-A $chain -p tcp -m conntrack --ctstate NEW --ctproto tcp --ctorigdstport $port -m conntrack --ctstate DNAT -m limit --limit 6/min -j LOG --log-prefix \"apiary-cf-origin: \" --log-level 4"
    echo "-A $chain -p tcp -m conntrack --ctstate NEW --ctproto tcp --ctorigdstport $port -m conntrack --ctstate DNAT -j DROP"
  done
  echo "-A $chain -m comment --comment \"cf-origin $checksum\" -j RETURN"
  echo ":$input_chain - [0:0]"
  for pair in $direct_ports; do
    echo "-A $input_chain -i $iface -p tcp --dport ${pair#*:} -m conntrack ! --ctstate DNAT -j REJECT --reject-with icmp-admin-prohibited"
  done
  echo 'COMMIT'
  echo '*nat'
  echo ":$direct_chain - [0:0]"
  echo "-A $direct_chain ! -i $iface -j RETURN"
  echo "-A $direct_chain -m addrtype ! --dst-type LOCAL -j RETURN"
  printf '%s\n' "$cidrs" | while read -r cidr; do
    echo "-A $direct_chain -s $cidr -j RETURN"
  done
  for pair in $direct_ports; do
    echo "-A $direct_chain -p tcp --dport ${pair%%:*} -j REDIRECT --to-ports ${pair#*:}"
  done
  echo 'COMMIT'
}

apply() {
  list=${1:-$list_file}
  [ -r "$list" ] || {
    echo "readable Cloudflare list required: $list" >&2; exit 2
  }
  payload=$(render "$list")
  # DOCKER-USER exists once dockerd has started; the unit orders after it.
  iptables -w -n -L DOCKER-USER >/dev/null 2>&1 || {
    echo 'DOCKER-USER chain missing (is docker running?)' >&2; exit 1
  }
  printf '%s\n' "$payload" | iptables-restore -w --noflush
  if ! iptables -w -C DOCKER-USER -j "$chain" 2>/dev/null; then
    iptables -w -I DOCKER-USER 1 -j "$chain"
  fi
  if ! iptables -w -C INPUT -j "$input_chain" 2>/dev/null; then
    iptables -w -I INPUT 1 -j "$input_chain"
  fi
  # Before Docker's own jump, which would send the connection to Traefik.
  if [ "$(iptables -w -t nat -S PREROUTING 1)" != "-A PREROUTING -j $direct_chain" ]; then
    iptables -w -t nat -D PREROUTING -j "$direct_chain" 2>/dev/null || true
    iptables -w -t nat -I PREROUTING 1 -j "$direct_chain"
  fi
}

refresh() {
  tmp=$(mktemp)
  trap 'rm -f "$tmp"' EXIT
  if ! curl -fsS --max-time 30 --retry 3 "$url" -o "$tmp"; then
    echo "fetch of $url failed; keeping the last good list" >&2
    exit 1
  fi
  # The published file has no trailing newline; read(1) needs one.
  printf '\n' >>"$tmp"
  if ! read_list "$tmp" >/dev/null; then
    echo "fetched list rejected; keeping the last good list" >&2
    exit 1
  fi
  if [ -r "$list_file" ] && [ "$(read_list "$tmp")" = "$(read_list "$list_file" 2>/dev/null || true)" ]; then
    apply "$list_file"
    echo "Cloudflare list unchanged ($(read_list "$list_file" | wc -l) ranges)"
    return
  fi
  install -d -m 0755 "$(dirname "$list_file")"
  if [ -r "$list_file" ]; then
    cp -p "$list_file" "$list_file.prev"
  fi
  read_list "$tmp" >"$list_file.new"
  chmod 0644 "$list_file.new"
  mv -f "$list_file.new" "$list_file"
  apply "$list_file"
  echo "Cloudflare list updated ($(read_list "$list_file" | wc -l) ranges)"
}

[ "$#" -ge 1 ] || usage
case "$1" in
  apply) apply "${2:-}" ;;
  refresh) refresh ;;
  render)
    [ "$#" -eq 2 ] || usage
    render "$2"
    ;;
  rollback)
    while iptables -w -C DOCKER-USER -j "$chain" 2>/dev/null; do
      iptables -w -D DOCKER-USER -j "$chain"
    done
    if iptables -w -n -L "$chain" >/dev/null 2>&1; then
      iptables -w -F "$chain"
      iptables -w -X "$chain"
    fi
    while iptables -w -C INPUT -j "$input_chain" 2>/dev/null; do
      iptables -w -D INPUT -j "$input_chain"
    done
    if iptables -w -n -L "$input_chain" >/dev/null 2>&1; then
      iptables -w -F "$input_chain"
      iptables -w -X "$input_chain"
    fi
    while iptables -w -t nat -C PREROUTING -j "$direct_chain" 2>/dev/null; do
      iptables -w -t nat -D PREROUTING -j "$direct_chain"
    done
    if iptables -w -t nat -n -L "$direct_chain" >/dev/null 2>&1; then
      iptables -w -t nat -F "$direct_chain"
      iptables -w -t nat -X "$direct_chain"
    fi
    ;;
  status)
    iptables -w -S DOCKER-USER
    iptables -w -S "$chain"
    iptables -w -S "$input_chain"
    iptables -w -t nat -S PREROUTING
    iptables -w -t nat -S "$direct_chain"
    ;;
  *) usage ;;
esac
