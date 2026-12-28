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
# Swarm tasks need a second hook (#4990). Docker's publish DNAT skips flows
# arriving on docker_gwbridge (`! -i docker_gwbridge`), the bridge every task
# leaves through. Such a flow to a host address is plain host INPUT and lands
# on docker-proxy, which FORWARD and DOCKER-USER never see. So the chain
# APIARY-SWARM-INPUT, hooked from INPUT, drops NEW flows to a loopback-only
# port on every interface but lo.
#
# Builder-only ports (#3587, the CI registry mirror): the optional third list
# names ports only a container on the default bridge may open, and only at one
# address (BRIDGE_IF docker0, BRIDGE_ADDR 172.16.0.1: where BuildKit builders
# live and what CI_REGISTRY_MIRROR names). Host processes reach them too.
# Everything else is dropped, on all three paths: the LAN, the tunnels, the
# hub, other bridges and swarm tasks. The same script guards precision, which
# has no hub-reachable list (an empty PORTS_FILE is fine).
#
# Swarm tasks and the host (#3587): a task leaves through docker_gwbridge
# (TASK_IFS) and could open every service the host listens on, on any of its
# addresses. The optional fourth list names the few host endpoints tasks really
# use, as `proto address port`. The address `dns` stands for the IPv4 name
# servers in the host's /etc/resolv.conf. Every other NEW flow from a task to the host is
# logged ("apiary-swarm-task: ") and dropped, on IPv4 and IPv6, and so is every
# NEW flow from a task straight into a Compose bridge. Tasks reach each other
# over their overlays and the internet as before; replies are ESTABLISHED.
#
# Other machines: a `deny NET` row in the same list names an address or a net
# (CIDR) of ours outside this host. A task may open only the endpoints the list
# allows there; every other NEW flow to it is logged and dropped. IPv4 only:
# the Docker networks have no IPv6 and the host forwards none.
#
# TASK_IFS holds the bridges the tasks leave through.
#
# IPv6 (#4977): docker-proxy also listens on [::] for every published port,
# and IPv6 is never DNATed here (no IPv6 Docker networks), so an IPv6 client
# (e.g. a LAN host on the uplink's link-local address) reaches the proxy as
# host INPUT, which the IPv4 DOCKER-USER rules never see. With a loopback or
# builder list the guard also builds the ip6tables chain APIARY-SWARM-HOST6:
# INPUT and DNATed DOCKER-USER flows to a port of either list are logged
# ("apiary-swarm-loopback6: ") and dropped unless they arrive on lo. This does
# not depend on the firewalld zones; scripts/install-homeserver.sh also takes
# the cockpit (9090) service out of the `public` zone. The hub-reachable
# sensor list stays IPv4-only: the hub path is IPv4 and firewalld `public`
# rejects those ports on IPv6.
#
# `apply` is a no-op when exactly this state is in place. Anything else it
# finds (a half-built chain after a failed apply, a lost hook, an older list
# or script) it removes and builds again. The units retry a failed apply and
# then raise the fleet's unit alarm (ops/alarms).
#
# `check` takes what apply takes, reads the lists and changes nothing.
#
# Usage (root): home-swarm-host-guard.sh apply|check PORTS_FILE [LOOPBACK_FILE [BUILDER_FILE [TASKS_FILE]]] | rollback | status
# Rows: `tcp 25` / `udp 69`, in TASKS_FILE `tcp 10.8.0.2 18083`, `udp dns 53` or `deny 10.8.0.3`; '#' comments. PORTS_FILE must name
# the published (host) port of every swarm sensor service; scripts/check-swarm-stacks.py
# fails a homeserver-pinned stack whose host-mode port is in neither
# ops/firewall/hosts/homeserver-swarm-host-ports.txt nor
# ops/firewall/hosts/homeserver-swarm-loopback-ports.txt (or, on either CI
# host, in its builder list <host>-swarm-builder-ports.txt).
set -eu
chain=APIARY-SWARM-HOST
chain6=APIARY-SWARM-HOST6
chain_in=APIARY-SWARM-INPUT
hub_if=${HUB_IF:-wg0}
hub_peer=${HUB_PEER:-10.8.0.1/32}
hub_addr=${HUB_ADDR:-10.8.0.2}
local_ifs=${LOCAL_IFS:-docker0 docker_gwbridge br-+}
bridge_if=${BRIDGE_IF:-docker0}
bridge_addr=${BRIDGE_ADDR:-172.16.0.1}
task_ifs=${TASK_IFS:-docker_gwbridge}
resolv_conf=${RESOLV_CONF:-/etc/resolv.conf}
# Part of the applied-state checksum, so a changed rule shape with an
# unchanged port list is not mistaken for the applied state.
rules_version=scope-dnat-ipv6-input-4

usage() {
  echo 'usage: home-swarm-host-guard.sh apply|check PORTS_FILE [LOOPBACK_FILE [BUILDER_FILE [TASKS_FILE]]]|rollback|status' >&2; exit 2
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

validate_tasks() {
  while read -r proto addr port extra; do
    case "$proto" in '' | '#'*) continue ;; tcp | udp | deny) ;; *)
      echo "invalid protocol: $proto" >&2; exit 2
      ;;
    esac
    if [ "$proto" = deny ]; then
      echo "$addr${port:+ }$port" | grep -Eq '^([0-9]{1,3}\.){3}[0-9]{1,3}(/([89]|[12][0-9]|3[0-2]))?$' && continue
      echo "invalid deny row: $proto $addr $port" >&2; exit 2
    fi
    case "$addr" in '' | *[!0-9.]*)
      echo "invalid address: $addr" >&2; exit 2
      ;;
    esac
    case "$port" in '' | *[!0-9]*)
      echo "invalid port: $port" >&2; exit 2
      ;;
    esac
    if [ "$port" -lt 1 ] || [ "$port" -gt 65535 ] || [ -n "${extra:-}" ]; then
      echo "invalid task row: $proto $addr $port" >&2
      exit 2
    fi
  done <"$1"
}

# LIST: the rows without comments, `dns` replaced by the host's IPv4 name
# servers. Fails when there is none yet, so the unit tries again.
resolve_tasks() {
  awk -v resolv="$resolv_conf" '
    BEGIN {
      while ((getline line <resolv) > 0)
        if (split(line, f, /[ \t]+/) >= 2 && f[1] == "nameserver" && f[2] ~ /^[0-9.]+$/) ns[++n] = f[2]
    }
    $1 == "" || $1 ~ /^#/ { next }
    $2 == "dns" && $1 != "deny" {
      if (!n) { print "no IPv4 name server in " resolv >"/dev/stderr"; exit 1 }
      $2 = ""
      for (i = 1; i <= n; i++) print $1, ns[i], $3 ($4 == "" ? "" : " " $4)
      next
    }
    { print }' "$1"
}

# TOOL CHAIN [MATCH...]: log and drop every NEW flow from a swarm task.
drop_task_flows() {
  tool=$1 to_chain=$2
  shift 2
  for task_if in $task_ifs; do
    "$tool" -w -A "$to_chain" -i "$task_if" "$@" -m conntrack --ctstate NEW \
      -m limit --limit 6/min -j LOG --log-prefix "apiary-swarm-task: " --log-level 4
    "$tool" -w -A "$to_chain" -i "$task_if" "$@" -m conntrack --ctstate NEW -j DROP
  done
}

# LIST: log and drop every NEW flow to the list's ports that no RETURN above
# let through, in the IPv4 INPUT chain and in the IPv6 chain.
local_only_input() {
  while read -r proto port extra; do
    case "$proto" in '' | '#'*) continue ;; esac
    iptables -w -A "$chain_in" -m conntrack --ctstate NEW --ctproto "$proto" --ctorigdstport "$port" \
      -m limit --limit 6/min -j LOG --log-prefix "apiary-swarm-input: " --log-level 4
    iptables -w -A "$chain_in" -m conntrack --ctstate NEW --ctproto "$proto" --ctorigdstport "$port" -j DROP
  done <"$1"
}

local_only_ipv6() {
  while read -r proto port extra; do
    case "$proto" in '' | '#'*) continue ;; esac
    ip6tables -w -A "$chain6" -m conntrack --ctstate NEW --ctproto "$proto" --ctorigdstport "$port" \
      -m limit --limit 6/min -j LOG --log-prefix "apiary-swarm-loopback6: " --log-level 4
    ip6tables -w -A "$chain6" -m conntrack --ctstate NEW --ctproto "$proto" --ctorigdstport "$port" -j DROP
  done <"$1"
}

# is_applied CHECKSUM LOCAL: every chain is complete (the checksum rule is the
# last one) and hooked. LOCAL is empty when there is no loopback or builder
# list, and then only the DOCKER-USER chain counts.
is_applied() {
  iptables -w -C DOCKER-USER -j "$chain" 2>/dev/null || return 1
  iptables -w -S "$chain" 2>/dev/null | grep -q -- "--comment $1" || return 1
  [ -n "$2" ] || return 0
  iptables -w -C INPUT -j "$chain_in" 2>/dev/null || return 1
  iptables -w -S "$chain_in" 2>/dev/null | grep -q -- "--comment $1" || return 1
  ip6tables -w -C INPUT -j "$chain6" 2>/dev/null || return 1
  ip6tables -w -S "$chain6" 2>/dev/null | grep -q -- "--comment $1" || return 1
  ip6tables -w -C DOCKER-USER -m conntrack --ctstate DNAT -j "$chain6" 2>/dev/null
}

# TOOL CHAIN PARENT [MATCH...]: unhook CHAIN from PARENT. TOOL CHAIN: delete it.
unhook() {
  tool=$1 of=$2 parent=$3
  shift 3
  while "$tool" -w -C "$parent" "$@" -j "$of" 2>/dev/null; do
    "$tool" -w -D "$parent" "$@" -j "$of"
  done
}

delete_chain() {
  if "$1" -w -n -L "$2" >/dev/null 2>&1; then
    "$1" -w -F "$2"
    "$1" -w -X "$2"
  fi
}

# TOOL CHAIN PARENT: an apply that stopped halfway through the change left only
# CHAIN-NEW hooked. It becomes CHAIN, which the next change then replaces.
keep_new() {
  ! "$1" -w -C "$3" -j "$2" 2>/dev/null || return 0
  "$1" -w -n -L "$2-NEW" >/dev/null 2>&1 || return 0
  unhook "$1" "$2" "$3"
  unhook "$1" "$2" DOCKER-USER -m conntrack --ctstate DNAT
  delete_chain "$1" "$2"
  "$1" -w -E "$2-NEW" "$2"
}

# [SUFFIX]: unhook and delete whatever exists of the three chains, complete or not.
remove_chains() {
  unhook iptables "$chain${1:-}" DOCKER-USER
  delete_chain iptables "$chain${1:-}"
  unhook iptables "$chain_in${1:-}" INPUT
  delete_chain iptables "$chain_in${1:-}"
  unhook ip6tables "$chain6${1:-}" INPUT
  unhook ip6tables "$chain6${1:-}" DOCKER-USER -m conntrack --ctstate DNAT
  delete_chain ip6tables "$chain6${1:-}"
}

[ "$#" -ge 1 ] || usage
action=$1
case "$action" in
  apply | check)
    { [ "$#" -ge 2 ] && [ "$#" -le 5 ] && [ -r "$2" ]; } || {
      echo 'readable port list required' >&2; exit 2
    }
    loopback=${3:-}
    if [ -n "$loopback" ] && [ ! -r "$loopback" ]; then
      echo "loopback port list $loopback is not readable" >&2; exit 2
    fi
    builder=${4:-}
    if [ -n "$builder" ] && [ ! -r "$builder" ]; then
      echo "builder port list $builder is not readable" >&2; exit 2
    fi
    tasks=${5:-}
    if [ -n "$tasks" ] && [ ! -r "$tasks" ]; then
      echo "task list $tasks is not readable" >&2; exit 2
    fi
    work=$(mktemp -d)
    trap 'rm -rf "$work"' EXIT
    ports=$(with_additional "$2" "$work/ports")
    validate "$ports"
    [ -z "$loopback" ] || validate "$loopback"
    [ -z "$builder" ] || validate "$builder"
    if [ -n "$tasks" ]; then
      resolved="$work/tasks"
      resolve_tasks "$tasks" >"$resolved" || exit 2
      tasks=$resolved
      validate_tasks "$tasks"
    fi
    [ "$action" = apply ] || exit 0
    checksum=$({
      cat "$ports"
      echo "$rules_version"
      if [ -n "$loopback" ]; then
        echo loopback
        cat "$loopback"
      fi
      if [ -n "$builder" ]; then
        echo "builder $bridge_if $bridge_addr"
        cat "$builder"
      fi
      if [ -n "$tasks" ]; then
        echo "tasks $task_ifs"
        cat "$tasks"
      fi
    } | sha256sum | cut -c1-12)
    ! is_applied "$checksum" "$loopback$builder$tasks" || exit 0
    # A failed apply, an older script or a changed list left something else
    # behind: build the state again, so a restart always heals. It is built
    # under other names and hooked in before the old chains go, so the ports
    # are never without a guard.
    keep_new iptables "$chain" DOCKER-USER
    keep_new iptables "$chain_in" INPUT
    keep_new ip6tables "$chain6" INPUT
    remove_chains -NEW
    old=$chain old_in=$chain_in old6=$chain6
    chain=$old-NEW chain_in=$old_in-NEW chain6=$old6-NEW
    # At boot this runs before dockerd, which then keeps the chain it finds.
    iptables -w -n -L DOCKER-USER >/dev/null 2>&1 || iptables -w -N DOCKER-USER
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
    # Builder-only ports: the default bridge at its one address, nothing else.
    if [ -n "$builder" ]; then
      while read -r proto port extra; do
        case "$proto" in '' | '#'*) continue ;; esac
        iptables -w -A "$chain" -i "$bridge_if" -m conntrack --ctstate NEW --ctproto "$proto" \
          --ctorigdst "$bridge_addr" --ctorigdstport "$port" -j RETURN
        iptables -w -A "$chain" -m conntrack --ctstate NEW --ctproto "$proto" --ctorigdstport "$port" \
          -m conntrack --ctstate DNAT \
          -m limit --limit 6/min -j LOG --log-prefix "apiary-swarm-builder: " --log-level 4
        iptables -w -A "$chain" -m conntrack --ctstate NEW --ctproto "$proto" --ctorigdstport "$port" \
          -m conntrack --ctstate DNAT -j DROP
      done <"$builder"
    fi
    # Swarm tasks: a port a Compose container publishes is DNATed and forwarded
    # into its bridge, so the allow-list is needed here as well as in INPUT.
    if [ -n "$tasks" ]; then
      while read -r proto addr port extra; do
        case "$proto" in '' | '#'* | deny) continue ;; esac
        for task_if in $task_ifs; do
          iptables -w -A "$chain" -i "$task_if" -m conntrack --ctstate NEW --ctproto "$proto" \
            --ctorigdst "$addr" --ctorigdstport "$port" -j RETURN
        done
      done <"$tasks"
      drop_task_flows iptables "$chain" -o br-+
      drop_task_flows iptables "$chain" -o docker0
      while read -r proto addr extra; do
        [ "$proto" = deny ] || continue
        drop_task_flows iptables "$chain" -d "$addr"
      done <"$tasks"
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
    done <"$ports"
    iptables -w -A "$chain" -m comment --comment "$checksum" -j RETURN
    if [ -n "$loopback$builder$tasks" ]; then
      # Swarm tasks arrive on docker_gwbridge, without DNAT, as host INPUT.
      iptables -w -N "$chain_in"
      iptables -w -A "$chain_in" -i lo -j RETURN
      iptables -w -A "$chain_in" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
      [ -z "$loopback" ] || local_only_input "$loopback"
      [ -z "$builder" ] || local_only_input "$builder"
      if [ -n "$tasks" ]; then
        while read -r proto addr port extra; do
          case "$proto" in '' | '#'* | deny) continue ;; esac
          for task_if in $task_ifs; do
            iptables -w -A "$chain_in" -i "$task_if" -p "$proto" -d "$addr" --dport "$port" -j RETURN
          done
        done <"$tasks"
        drop_task_flows iptables "$chain_in"
      fi
      iptables -w -A "$chain_in" -m comment --comment "$checksum" -j RETURN
      iptables -w -I INPUT 1 -j "$chain_in"
      ip6tables -w -N "$chain6"
      ip6tables -w -A "$chain6" -i lo -j RETURN
      ip6tables -w -A "$chain6" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
      [ -z "$loopback" ] || local_only_ipv6 "$loopback"
      [ -z "$builder" ] || local_only_ipv6 "$builder"
      [ -z "$tasks" ] || drop_task_flows ip6tables "$chain6"
      ip6tables -w -A "$chain6" -m comment --comment "$checksum" -j RETURN
      ip6tables -w -I INPUT 1 -j "$chain6"
      # Only flows Docker's publish DNAT rewrote, as for IPv4 (#3769).
      ip6tables -w -n -L DOCKER-USER >/dev/null 2>&1 || ip6tables -w -N DOCKER-USER
      ip6tables -w -I DOCKER-USER 1 -m conntrack --ctstate DNAT -j "$chain6"
    fi
    iptables -w -I DOCKER-USER 1 -j "$chain"
    chain=$old chain_in=$old_in chain6=$old6
    remove_chains
    iptables -w -E "$chain-NEW" "$chain"
    if [ -n "$loopback$builder$tasks" ]; then
      iptables -w -E "$chain_in-NEW" "$chain_in"
      ip6tables -w -E "$chain6-NEW" "$chain6"
    fi
    ;;
  rollback)
    remove_chains -NEW
    remove_chains
    ;;
  status)
    iptables -w -S DOCKER-USER
    iptables -w -S "$chain"
    iptables -w -S INPUT | grep -- "$chain_in" || true
    iptables -w -S "$chain_in" 2>/dev/null || echo "$chain_in not present (no loopback or builder list applied)"
    ip6tables -w -S INPUT
    ip6tables -w -S "$chain6" 2>/dev/null || echo "$chain6 not present (no loopback list applied)"
    ;;
  *)
    echo "unknown action: $1" >&2; exit 2
    ;;
esac
