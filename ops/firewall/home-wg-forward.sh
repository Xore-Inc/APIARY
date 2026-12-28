#!/bin/sh
# Restrict Docker-published services on the existing homeserver hub tunnel.
set -eu
chain=APIARY-WG-IN

# CHAIN: unhook and delete it, complete or not.
remove_chain() {
  while iptables -w -C DOCKER-USER -i wg0 -j "$1" 2>/dev/null; do
    iptables -w -D DOCKER-USER -i wg0 -j "$1"
  done
  if iptables -w -n -L "$1" >/dev/null 2>&1; then
    iptables -w -F "$1"
    iptables -w -X "$1"
  fi
}

# Ports an installation added for add-ons of an additional source
# (docs/MODULES.md), from additional-host-ports.txt beside the given list, or
# from ADDITIONAL_PORTS. Prints the list to apply: the given one, or both
# together in $2. A row outside the numbers kept for these add-ons is left out
# and named: it must not keep the platform's own rows from being applied.
additional_rows() {
  bad=0
  while read -r proto port extra || [ -n "$proto" ]; do
    case "$proto" in '' | '#'*) continue ;; esac
    case "$proto $port" in
      'tcp 197'[0-4][0-9] | 'udp 197'[0-4][0-9])
        if [ -z "$extra" ]; then
          echo "$proto $port"
          continue
        fi
        ;;
    esac
    echo "additional port row left out: $proto $port $extra" >&2
    bad=1
  done <"$1"
  return "$bad"
}

with_additional() {
  extra_file=${ADDITIONAL_PORTS:-$(dirname "$1")/additional-host-ports.txt}
  if [ -e "$extra_file" ]; then
    { cat "$1" && echo; } >"$2" || return 2
    additional_rows "$extra_file" >>"$2" || [ "$action" = apply ] || return 2
    echo "$2"
  else
    echo "$1"
  fi
}

[ "$#" -ge 1 ] || {
  echo 'usage: home-wg-forward.sh apply|check PORTS_FILE|rollback|status' >&2; exit 2
}
action=$1
case "$action" in
  apply | check)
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
    [ "$action" = apply ] || exit 0
    checksum=$(sha256sum "$ports" | cut -c1-12)
    if iptables -w -C DOCKER-USER -i wg0 -j "$chain" 2>/dev/null &&
      iptables -w -S "$chain" 2>/dev/null | grep -q -- "--comment $checksum"; then
      exit 0
    fi
    # At boot this runs before dockerd, which then keeps the chain it finds.
    iptables -w -n -L DOCKER-USER >/dev/null 2>&1 || iptables -w -N DOCKER-USER
    # A half-built chain, a lost hook or an older list: build it again under
    # another name, hook that in and only then take the old one out. So the
    # ports are never without a guard.
    new=$chain-NEW
    # An apply that stopped between the two left only the new one hooked: keep it
    # as the old one.
    if ! iptables -w -C DOCKER-USER -i wg0 -j "$chain" 2>/dev/null &&
      iptables -w -n -L "$new" >/dev/null 2>&1; then
      remove_chain "$chain"
      iptables -w -E "$new" "$chain"
    fi
    remove_chain "$new"
    iptables -w -N "$new"
    iptables -w -A "$new" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    while read -r proto port extra; do
      case "$proto" in '' | '#'*) continue ;; tcp | udp) ;; *)
        echo "invalid protocol: $proto" >&2; exit 2
        ;;
      esac
      iptables -w -A "$new" -s 10.8.0.1/32 -m conntrack --ctstate NEW --ctproto "$proto" --ctorigdst 10.8.0.2 --ctorigdstport "$port" -j RETURN
    done <"$ports"
    iptables -w -A "$new" -m comment --comment "$checksum" -j DROP
    iptables -w -I DOCKER-USER 1 -i wg0 -j "$new"
    remove_chain "$chain"
    iptables -w -E "$new" "$chain"
    ;;
  rollback)
    remove_chain "$chain-NEW"
    remove_chain "$chain"
    ;;
  status)
    iptables -w -S DOCKER-USER
    iptables -w -S "$chain"
    ;;
  *)
    echo "unknown action: $1" >&2; exit 2
    ;;
esac
