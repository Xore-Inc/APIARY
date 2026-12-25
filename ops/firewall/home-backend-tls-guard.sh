#!/bin/sh
# home-backend-tls-guard.sh: only named peers may open the backend's mutual-TLS
# listeners (#3577, transport decision on #3870). Runbook: apiary-backend's docs/BACKEND-TLS.md.
#
# backend-service and backend-service-mounted publish their TLS listeners on
# host ports bound to one homeserver address (BACKEND_TLS_BIND). Published
# ports are DNATed and filtered in FORWARD, so firewalld INPUT zones never see
# them (#3593); the DOCKER-USER chain is the control. This chain lets a NEW
# flow to a listed port through only when it arrives on a listed interface
# from a listed source; every other NEW flow to that port is logged
# (rate-limited) and dropped. Only flows Docker's publish DNAT rewrote are
# matched (`--ctstate DNAT`, as in home-swarm-host-guard.sh), so container
# traffic on the same port numbers is untouched. Host-local callers (curl on
# the homeserver itself) do not pass FORWARD and are not affected.
#
# The client certificate is still required on top of this: the guard decides
# who can open a connection, mTLS decides who completes one.
#
# Usage (root): home-backend-tls-guard.sh apply PEERS_FILE | rollback | status
# PEERS_FILE rows ('#' comments):
#   port <tcp-port>                   a published TLS listener (host) port
#   peer <interface> <source-cidr>    may open every listed port
# Example: ops/firewall/hosts/homeserver-backend-tls-peers.example
set -eu
chain=APIARY-BACKEND-TLS
# Part of the applied-state checksum, so a changed rule shape with an
# unchanged peers file is not mistaken for the applied state.
rules_version=backend-tls-1

usage() {
  echo 'usage: home-backend-tls-guard.sh apply PEERS_FILE|rollback|status' >&2
  exit 2
}

ports=
peers=
parse() {
  while read -r kind a b extra; do
    case "$kind" in
      '' | '#'*) continue ;;
      port)
        case "$a" in '' | *[!0-9]*)
          echo "invalid port: $a" >&2
          exit 2
          ;;
        esac
        if [ "$a" -lt 1 ] || [ "$a" -gt 65535 ] || [ -n "$b" ]; then
          echo "invalid port row: port $a $b" >&2
          exit 2
        fi
        ports="$ports $a"
        ;;
      peer)
        case "$a" in '' | *[!A-Za-z0-9_.+-]*)
          echo "invalid interface: $a" >&2
          exit 2
          ;;
        esac
        case "$b" in */*) ;; *)
          echo "peer source must be a CIDR: $b" >&2
          exit 2
          ;;
        esac
        case "$b" in *[!0-9./]*)
          echo "invalid peer source: $b" >&2
          exit 2
          ;;
        esac
        [ -z "${extra:-}" ] || {
          echo "invalid peer row: peer $a $b $extra" >&2
          exit 2
        }
        peers="$peers $a=$b"
        ;;
      *)
        echo "unknown row: $kind" >&2
        exit 2
        ;;
    esac
  done <"$1"
  [ -n "$ports" ] || {
    echo 'no port rows' >&2
    exit 2
  }
}

[ "$#" -ge 1 ] || usage
case "$1" in
  apply)
    { [ "$#" -eq 2 ] && [ -r "$2" ]; } || {
      echo 'readable peers file required' >&2
      exit 2
    }
    parse "$2"
    checksum=$({
      grep -v -e '^[[:space:]]*#' -e '^[[:space:]]*$' "$2"
      echo "$rules_version"
    } | sha256sum | cut -c1-12)
    if iptables -w -n -L "$chain" >/dev/null 2>&1; then
      if iptables -w -C DOCKER-USER -j "$chain" 2>/dev/null &&
        iptables -w -S "$chain" | grep -q -- "--comment $checksum"; then
        exit 0
      fi
      echo "$chain already exists; rollback before changing the peers file" >&2
      exit 1
    fi
    # At boot this runs before dockerd, which then keeps the chain it finds.
    iptables -w -n -L DOCKER-USER >/dev/null 2>&1 || iptables -w -N DOCKER-USER
    iptables -w -N "$chain"
    iptables -w -A "$chain" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    for port in $ports; do
      for peer in $peers; do
        iptables -w -A "$chain" -i "${peer%%=*}" -s "${peer#*=}" \
          -m conntrack --ctstate NEW --ctproto 6 --ctorigdstport "$port" -j RETURN
      done
      iptables -w -A "$chain" -m conntrack --ctstate NEW --ctproto 6 --ctorigdstport "$port" \
        -m conntrack --ctstate DNAT \
        -m limit --limit 6/min -j LOG --log-prefix "apiary-backend-tls: " --log-level 4
      iptables -w -A "$chain" -m conntrack --ctstate NEW --ctproto 6 --ctorigdstport "$port" \
        -m conntrack --ctstate DNAT -j DROP
    done
    iptables -w -A "$chain" -m comment --comment "$checksum" -j RETURN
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
    ;;
  status)
    iptables -w -S DOCKER-USER
    iptables -w -S "$chain"
    ;;
  *)
    echo "unknown action: $1" >&2
    exit 2
    ;;
esac
