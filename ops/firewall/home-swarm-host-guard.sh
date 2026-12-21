#!/bin/sh
# home-swarm-host-guard.sh: keep swarm host-mode sensor ports off the LAN (#3593).
#
# A Compose sensor publishes on 10.8.0.2 only. A swarm service cannot bind a
# published port to one address: `mode: host` publishes on every address of
# the node, so the same port would also answer on the homeserver LAN
# interfaces, on the fibre tunnels and from local Docker bridges. Published
# ports are DNATed and filtered in FORWARD, so the DOCKER-USER chain is the
# control (firewalld INPUT zones never see them).
#
# For every port in the list, only the hub path stays open: NEW flows from
# the VPS (10.8.0.1) on wg0 to 10.8.0.2, which home-wg-forward.sh
# (APIARY-WG-IN) then checks against its own port list. Every other NEW flow
# to that port is logged (rate-limited) and dropped. Ports not in the list
# are not touched.
#
# Scope (#3769): only flows Docker's publish DNAT rewrote are dropped
# (`--ctstate DNAT`). On the homeserver the only DNAT entry point is nat
# PREROUTING/OUTPUT `-m addrtype --dst-type LOCAL -j DOCKER`, so a flow is in
# DNAT state exactly when its original destination was one of the host's own
# addresses (LAN, fibre, tunnels, 10.8.0.2, bridge gateways). Container-to-
# container traffic, container egress to a remote host and routed VM traffic
# keep their original destination, are never DNATed, and pass whatever their
# destination port: a guarded port may also be a port that other workloads
# use internally (8080, 8090, 3389).
#
# Local containers may still reach the hub address 10.8.0.2 (LOCAL_IFS,
# default the Docker bridges), as they could while the sensors were Compose
# services published on 10.8.0.2: e.g. the sonicwall-sma decoy's AMC relay hop
# to api-honeypot at 10.8.0.2:18083. The LAN interfaces are not in that list.
#
# Loopback-only ports (#3587, the ghidra stack): a Compose service could
# publish on 127.0.0.1 alone, a swarm service cannot. The optional second
# list names ports that only host processes may reach (through docker-proxy
# on 127.0.0.1, which is host-local and never passes FORWARD). Every NEW
# DNAT flow to such a port is dropped BEFORE the hub and local-bridge
# exemptions, so neither the VPS, a LAN client nor a local container can
# open it through a host address.
#
# IPv6 (#4977): docker-proxy also listens on [::] for every published port,
# and IPv6 is never DNATed here (no IPv6 Docker networks), so an IPv6 client
# (e.g. a LAN host on the uplink's link-local address) reaches the proxy as
# host INPUT, which the IPv4 DOCKER-USER rules never see. With a loopback list
# the guard also builds the ip6tables chain APIARY-SWARM-HOST6: INPUT and
# DNATed DOCKER-USER flows to a loopback-only port are logged
# ("apiary-swarm-loopback6: ") and dropped unless they arrive on lo. This does
# not depend on the firewalld zones; scripts/install-homeserver.sh also takes
# the cockpit (9090) service out of the `public` zone. The hub-reachable
# sensor list stays IPv4-only: the hub path is IPv4 and firewalld `public`
# rejects those ports on IPv6.
#
# Usage (root): home-swarm-host-guard.sh apply PORTS_FILE [LOOPBACK_FILE] | rollback | status
# Rows in both files: `tcp 25` / `udp 69`; '#' comments. PORTS_FILE must name
# the published (host) port of every swarm sensor service; scripts/check-swarm-stacks.py
# fails a homeserver-pinned stack whose host-mode port is in neither
# ops/firewall/hosts/homeserver-swarm-host-ports.txt nor
# ops/firewall/hosts/homeserver-swarm-loopback-ports.txt.
set -eu
chain=APIARY-SWARM-HOST
chain6=APIARY-SWARM-HOST6
hub_if=${HUB_IF:-wg0}
hub_peer=${HUB_PEER:-10.8.0.1/32}
hub_addr=${HUB_ADDR:-10.8.0.2}
local_ifs=${LOCAL_IFS:-docker0 docker_gwbridge br-+}
# Part of the applied-state checksum, so a changed rule shape with an
# unchanged port list is not mistaken for the applied state.
rules_version=scope-dnat-ipv6-2

usage() {
  echo 'usage: home-swarm-host-guard.sh apply PORTS_FILE [LOOPBACK_FILE]|rollback|status' >&2; exit 2
}

validate() {
  while read -r proto port extra; do
    case "$proto" in '' | '#'*) continue ;; tcp | udp) ;; *)
      echo "invalid protocol: $proto" >&2; exit 2
      ;;
    esac
    case "$port" in '' | *[!0-9]*)
      echo "invalid port: $port" >&2; exit 2
      ;;
    esac
    if [ "$port" -lt 1 ] || [ "$port" -gt 65535 ] || [ -n "${extra:-}" ]; then
      echo "invalid port row: $proto $port" >&2
      exit 2
    fi
  done <"$1"
}

[ "$#" -ge 1 ] || usage
case "$1" in
  apply)
    { { [ "$#" -eq 2 ] || [ "$#" -eq 3 ]; } && [ -r "$2" ]; } || {
      echo 'readable port list required' >&2; exit 2
    }
    loopback=${3:-}
    if [ -n "$loopback" ] && [ ! -r "$loopback" ]; then
      echo "loopback port list $loopback is not readable" >&2; exit 2
    fi
    validate "$2"
    [ -z "$loopback" ] || validate "$loopback"
    checksum=$({
      cat "$2"
      echo "$rules_version"
      if [ -n "$loopback" ]; then
        echo loopback
        cat "$loopback"
      fi
    } | sha256sum | cut -c1-12)
    if iptables -w -n -L "$chain" >/dev/null 2>&1; then
      if iptables -w -C DOCKER-USER -j "$chain" 2>/dev/null &&
        iptables -w -S "$chain" | grep -q -- "--comment $checksum" &&
        { [ -z "$loopback" ] || {
          ip6tables -w -C INPUT -j "$chain6" 2>/dev/null &&
            ip6tables -w -S "$chain6" | grep -q -- "--comment $checksum"
        }; }; then
        exit 0
      fi
      echo "$chain already exists; rollback before changing the port list" >&2
      exit 1
    fi
    if ip6tables -w -n -L "$chain6" >/dev/null 2>&1; then
      echo "$chain6 already exists; rollback before applying" >&2
      exit 1
    fi
    iptables -w -N "$chain"
    iptables -w -A "$chain" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    # Loopback-only ports first: no exemption below may open them.
    if [ -n "$loopback" ]; then
      while read -r proto port extra; do
        case "$proto" in '' | '#'*) continue ;; esac
        iptables -w -A "$chain" -m conntrack --ctstate NEW --ctproto "$proto" --ctorigdstport "$port" \
          -m conntrack --ctstate DNAT \
          -m limit --limit 6/min -j LOG --log-prefix "apiary-swarm-loopback: " --log-level 4
        iptables -w -A "$chain" -m conntrack --ctstate NEW --ctproto "$proto" --ctorigdstport "$port" \
          -m conntrack --ctstate DNAT -j DROP
      done <"$loopback"
    fi
    iptables -w -A "$chain" -i "$hub_if" -s "$hub_peer" -m conntrack --ctorigdst "$hub_addr" -j RETURN
    for local_if in $local_ifs; do
      iptables -w -A "$chain" -i "$local_if" -m conntrack --ctorigdst "$hub_addr" -j RETURN
    done
    while read -r proto port extra; do
      case "$proto" in '' | '#'*) continue ;; esac
      iptables -w -A "$chain" -m conntrack --ctstate NEW --ctproto "$proto" --ctorigdstport "$port" \
        -m conntrack --ctstate DNAT \
        -m limit --limit 6/min -j LOG --log-prefix "apiary-swarm-host: " --log-level 4
      iptables -w -A "$chain" -m conntrack --ctstate NEW --ctproto "$proto" --ctorigdstport "$port" \
        -m conntrack --ctstate DNAT -j DROP
    done <"$2"
    iptables -w -A "$chain" -m comment --comment "$checksum" -j RETURN
    if [ -n "$loopback" ]; then
      ip6tables -w -N "$chain6"
      ip6tables -w -A "$chain6" -i lo -j RETURN
      ip6tables -w -A "$chain6" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
      while read -r proto port extra; do
        case "$proto" in '' | '#'*) continue ;; esac
        ip6tables -w -A "$chain6" -m conntrack --ctstate NEW --ctproto "$proto" --ctorigdstport "$port" \
          -m limit --limit 6/min -j LOG --log-prefix "apiary-swarm-loopback6: " --log-level 4
        ip6tables -w -A "$chain6" -m conntrack --ctstate NEW --ctproto "$proto" --ctorigdstport "$port" -j DROP
      done <"$loopback"
      ip6tables -w -A "$chain6" -m comment --comment "$checksum" -j RETURN
      ip6tables -w -I INPUT 1 -j "$chain6"
      # Only flows Docker's publish DNAT rewrote, as for IPv4 (#3769); Docker
      # creates the IPv6 DOCKER-USER chain only with ip6tables enabled.
      if ip6tables -w -n -L DOCKER-USER >/dev/null 2>&1; then
        ip6tables -w -I DOCKER-USER 1 -m conntrack --ctstate DNAT -j "$chain6"
      fi
    fi
    iptables -w -I DOCKER-USER 1 -j "$chain"
    ;;
  rollback)
    while iptables -w -C DOCKER-USER -j "$chain" 2>/dev/null; do
      iptables -w -D DOCKER-USER -j "$chain"
    done
    if iptables -w -n -L "$chain" >/dev/null 2>&1; then
      iptables -w -F "$chain"
      iptables -w -X "$chain"
    fi
    while ip6tables -w -C INPUT -j "$chain6" 2>/dev/null; do
      ip6tables -w -D INPUT -j "$chain6"
    done
    while ip6tables -w -C DOCKER-USER -m conntrack --ctstate DNAT -j "$chain6" 2>/dev/null; do
      ip6tables -w -D DOCKER-USER -m conntrack --ctstate DNAT -j "$chain6"
    done
    if ip6tables -w -n -L "$chain6" >/dev/null 2>&1; then
      ip6tables -w -F "$chain6"
      ip6tables -w -X "$chain6"
    fi
    ;;
  status)
    iptables -w -S DOCKER-USER
    iptables -w -S "$chain"
    ip6tables -w -S INPUT
    ip6tables -w -S "$chain6" 2>/dev/null || echo "$chain6 not present (no loopback list applied)"
    ;;
  *)
    echo "unknown action: $1" >&2; exit 2
    ;;
esac
