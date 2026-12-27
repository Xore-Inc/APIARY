#!/bin/sh
# Restrict Docker-published services on the existing homeserver hub tunnel.
set -eu
chain=APIARY-WG-IN

remove_chain() {
  while iptables -w -C DOCKER-USER -i wg0 -j "$chain" 2>/dev/null; do
    iptables -w -D DOCKER-USER -i wg0 -j "$chain"
  done
  if iptables -w -n -L "$chain" >/dev/null 2>&1; then
    iptables -w -F "$chain"
    iptables -w -X "$chain"
  fi
}

# Ports an installation added for add-ons of an additional source
# (docs/MODULES.md), from additional-host-ports.txt beside the given list.
# Prints the list to apply: the given one, or both together in $2.
with_additional() {
  extra="$(dirname "$1")/additional-host-ports.txt"
  if [ -e "$extra" ]; then
    { cat "$1" && echo && cat "$extra"; } >"$2" || return 2
    echo "$2"
  else
    echo "$1"
  fi
}

[ "$#" -ge 1 ] || {
  echo 'usage: home-wg-forward.sh apply PORTS_FILE|rollback|status' >&2; exit 2
}
case "$1" in
  apply)
    if [ "$#" -ne 2 ] || [ ! -r "$2" ]; then
      echo 'readable port list required' >&2
      exit 2
    fi
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    ports=$(with_additional "$2" "$work/ports")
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
    done <"$ports"
    checksum=$(sha256sum "$ports" | cut -c1-12)
    if iptables -w -C DOCKER-USER -i wg0 -j "$chain" 2>/dev/null &&
      iptables -w -S "$chain" 2>/dev/null | grep -q -- "--comment $checksum"; then
      exit 0
    fi
    # At boot this runs before dockerd, which then keeps the chain it finds.
    iptables -w -n -L DOCKER-USER >/dev/null 2>&1 || iptables -w -N DOCKER-USER
    # A half-built chain, a lost hook or an older list: build it again.
    remove_chain
    iptables -w -N "$chain"
    iptables -w -A "$chain" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    while read -r proto port extra; do
      case "$proto" in '' | '#'*) continue ;; tcp | udp) ;; *)
        echo "invalid protocol: $proto" >&2; exit 2
        ;;
      esac
      iptables -w -A "$chain" -s 10.8.0.1/32 -m conntrack --ctstate NEW --ctproto "$proto" --ctorigdst 10.8.0.2 --ctorigdstport "$port" -j RETURN
    done <"$ports"
    iptables -w -A "$chain" -m comment --comment "$checksum" -j DROP
    iptables -w -I DOCKER-USER 1 -i wg0 -j "$chain"
    ;;
  rollback)
    remove_chain
    ;;
  status)
    iptables -w -S DOCKER-USER
    iptables -w -S "$chain"
    ;;
  *)
    echo "unknown action: $1" >&2; exit 2
    ;;
esac
