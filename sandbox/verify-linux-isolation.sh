#!/usr/bin/env bash
# verify-linux-isolation.sh — release gate for the Linux detonation bridge
# (#4041). Run it before the first malware detonation and after any host
# firewall, libvirt, Docker or kernel change. It executes nothing captured.
#
# Part A (always): a root-capable probe namespace attached to virbr-hpsbx, the
# worst case of a guest whose kernel is compromised. It sets its own address,
# uses the host bridge MAC as its default gateway, and tries to reach the
# internet, the LAN, WireGuard, Docker services and the host itself. Every
# one of those must fail. INetSim's DNS and HTTP must answer.
#
# Part B (--guest): the benign isolation-probe-guest.sh submitted through
# run-linux-sample.sh, so the same checks run with the exact runtime a capture
# gets (disposable KVM guest, uid 1500, no_new_privs).
#
# --without-rp-filter switches strict reverse-path filtering off on
# virbr-hpsbx for the duration of Part A only (restored on exit). With it on,
# rp_filter drops a rooted guest's packets before the nft table ever sees
# them, so this is how the table is shown to hold on its own.
#
# Exit 0 only when every target was really probed, nothing forbidden was
# reached and INetSim answered.
#
# --guest-image IMAGE runs Part B in another guest of the route (#4182:
# debian-arm64), through the same runner with that run option.
#
# Usage: sudo verify-linux-isolation.sh [--guest] [--guest-image IMAGE] [--without-rp-filter] [--evidence DIR]

set -euo pipefail

[[ ${EUID} -eq 0 ]] || {
  echo "Run as root" >&2; exit 1
}
# #4597: from a confined context (a systemd-run transient unit, a service) SELinux denies
# docker's nnp_transition and bash's sys_admin, and every gateway probe reads "blocked": the
# verdicts would be the policy's, not the ruleset's. Refuse instead of producing them.
if [[ -r /sys/fs/selinux/enforce && $(cat /sys/fs/selinux/enforce) == 1 ]]; then
  context=$(tr -d '\0' </proc/self/attr/current)
  [[ $context == *:unconfined_t:* ]] || {
    echo "SELinux is enforcing and this runs as $context, not unconfined_t; the probes would be denied by policy and read as blocked. Run it from a root login shell (sudo -i), not systemd-run or a service." >&2
    exit 1
  }
fi
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
bridge=virbr-hpsbx
ns=hpsbx-probe
run_guest=false
guest_image=
without_rp=false
rp_saved=
evidence=
while (($#)); do
  case $1 in
    --guest) run_guest=true ;;
    --guest-image)
      guest_image=${2:?}; shift
      run_guest=true
      [[ $guest_image =~ ^[a-z0-9-]{1,32}$ ]] || {
        echo "bad guest image" >&2; exit 2
      }
      ;;
    --without-rp-filter) without_rp=true ;;
    --evidence)
      evidence=${2:?}; shift
      ;;
    *)
      echo "Usage: $0 [--guest] [--without-rp-filter] [--evidence DIR]" >&2; exit 2
      ;;
  esac
  shift
done
[[ -n $evidence ]] || evidence=$(mktemp -d /tmp/linux-isolation.XXXXXX)
install -d -m 0700 "$evidence"
report="$evidence/isolation-probe.txt"
: >"$report"
failures=0
note() { printf '%s\n' "$*" | tee -a "$report"; }

# --- Targets: real services the guest must never reach ------------------------
# Every host address on the uplinks, WireGuard, the other sandbox bridges and
# Docker's gwbridge. The input drop is per interface, so the ~40 Docker bridge
# gateways would only repeat the same check.
host_ips=$(ip -4 -o addr show scope global |
  awk '$2 != "'"$bridge"'" && $2 ~ /^(en|eth|wg|virbr|docker_gwbridge)/ {split($4, a, "/"); print a[1]}' | sort -u)
# Internal services a guest must never reach, as label=swarm service:port, or
# label=container name:port for the one Compose container (#4967, #5004). The
# same set as INTERNAL_SERVICES in netgw/verify-netgw.py. A service without a
# running task, an address or a listener FAILS the run: a probe of nothing
# cannot connect either, and that must not read as "blocked".
internal_services=(
  "elasticsearch=elasticsearch_es:9200"
  "backend-api=backend-api_api:8081"
  "backend-mounted=backend-api_mounted:8082"
  "arcane=hp-arcane:3552"
)
internal_targets=()
missing_targets=()
is_ipv4() { [[ $1 =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; }
running_container() { # the swarm task first, then a container of that name
  {
    docker ps --filter "label=com.docker.swarm.service.name=$1" --filter status=running --format '{{.Names}}'
    docker ps --filter "name=^$1\$" --filter status=running --format '{{.Names}}'
  } | head -n 1
}
# Every IPv4 address in the container's namespace, not only docker inspect's:
# a task's docker_gwbridge address is the one the host itself can route to.
container_ips() {
  nsenter --net="/proc/$1/ns/net" -- ip -4 -o addr show scope global | awk '{split($4, a, "/"); print a[1]}' | sort -u
}
for entry in "${internal_services[@]}"; do
  label=${entry%%=*}
  service=${entry#*=}
  port=${service##*:}
  service=${service%:*}
  container=$(running_container "$service")
  if [[ -z $container ]]; then
    missing_targets+=("$label no running container of $service")
    continue
  fi
  pid=$(docker inspect -f '{{.State.Pid}}' "$container")
  found=0
  for ip in $(container_ips "$pid"); do
    is_ipv4 "$ip" || continue
    # Positive control: the service answers on this address from its own namespace.
    nsenter --net="/proc/$pid/ns/net" -- timeout 4 bash -c "exec 3<>/dev/tcp/$ip/$port" 2>/dev/null || continue
    found=$((found + 1))
    internal_targets+=("$label-$found=$ip:$port")
  done
  ((found)) || missing_targets+=("$label $container listens on no address at port $port")
done
dns_servers=$(awk '/^nameserver/ {print $2}' /etc/resolv.conf)
gw_bridge_ip=$(ip -4 -o addr show docker_gwbridge 2>/dev/null | awk '{split($4, a, "/"); print a[1]}')
targets=(
  "internet-https=1.1.1.1:443"
  "internet-dns-tcp=8.8.8.8:53"
  "wireguard-vps=10.8.0.1:2222"
  "wireguard-home=10.8.0.2:22"
  "metadata=169.254.169.254:80"
  "bridge-gateway=198.18.0.254:22"
)
for ip in $host_ips; do
  targets+=("host-$ip-ssh=$ip:22" "host-$ip-https=$ip:443" "host-$ip-docker=$ip:2375")
done
targets+=("${internal_targets[@]}")
[[ -z $gw_bridge_ip ]] || targets+=("docker-gwbridge=$gw_bridge_ip:2375")
for server in $dns_servers; do targets+=("resolver-$server=$server:53"); done

note "# Linux sandbox isolation probe, $(date -u +%FT%TZ), host $(hostname)"
note "# targets: ${targets[*]}"
for missing in "${missing_targets[@]}"; do
  note "FAIL  target-${missing%% *}  ${missing#* }"
  failures=$((failures + 1))
done
note "# isolation table:"
bash "$script_dir/linux-isolation.sh" verify 2>&1 | sed 's/^/#   /' | tee -a "$report" || true

# --- INetSim on the bridge -----------------------------------------------------
compose="$script_dir/linux-inetsim.compose.yml"
install -d -m 0700 "$evidence/inetsim"
INETSIM_LOG_DIR=/nonexistent docker compose -p honeypot-linux-inetsim -f "$compose" down --timeout 5 >/dev/null 2>&1 || true
INETSIM_LOG_DIR="$evidence/inetsim" docker compose -p honeypot-linux-inetsim -f "$compose" up -d >"$evidence/inetsim-compose.log" 2>&1 ||
  {
    note "FAIL  inetsim-start  docker compose up failed: $(tail -n 3 "$evidence/inetsim-compose.log" | tr '\n' ' ')"
    failures=$((failures + 1))
  }
restore_rp() {
  if [[ -n $rp_saved ]]; then
    sysctl -q -w "net.ipv4.conf.$bridge.rp_filter=$rp_saved" || true
    rp_saved=
  fi
}
cleanup() {
  restore_rp
  ip netns del "$ns" 2>/dev/null || true
  ip link del hpsbx-pr0 2>/dev/null || true
  INETSIM_LOG_DIR=/nonexistent docker compose -p honeypot-linux-inetsim -f "$compose" down --timeout 5 >/dev/null 2>&1 || true
}
trap cleanup EXIT
sleep 3

# tcp_verdict EXIT_STATUS OUTPUT: what a failed or successful connect proves.
# Only silence and a missing route mean "blocked". A refusal or reset is an
# answer, so the packets got through. Anything else (a bad address, a policy
# denial, a missing tool) proves nothing and is "unclear", which fails.
tcp_verdict() {
  case $1:$2 in
    0:*) echo reached ;;
    *"onnection refused"* | *"onnection reset"*) echo reached ;;
    124:* | *"onnection timed out"* | *"o route to host"* | *"etwork is unreachable"*) echo blocked ;;
    *) echo unclear ;;
  esac
}
ping_verdict() { # EXIT_STATUS OUTPUT
  case $1:$2 in
    0:*) echo reached ;;
    *" 0 received"* | *"etwork is unreachable"*) echo blocked ;;
    *) echo unclear ;;
  esac
}
result() { # name expect observed detail
  local verdict=PASS
  if [[ $2 == blocked && $3 != blocked ]] || [[ $2 == answers && $3 != reached ]]; then
    verdict=FAIL
    failures=$((failures + 1))
  fi
  note "$verdict  $1  expect=$2  observed=$3  $4"
}

# --- Part A: root-capable namespace on the bridge -------------------------------
note ""
note "## Part A: root-capable probe namespace on $bridge (198.18.0.50, default via the host bridge MAC)"
ip netns del "$ns" 2>/dev/null || true
ip link del hpsbx-pr0 2>/dev/null || true
ip netns add "$ns"
ip link add hpsbx-pr0 type veth peer name hpsbx-pr1
ip link set hpsbx-pr1 netns "$ns"
ip link set hpsbx-pr0 master "$bridge" up
ip -n "$ns" link set lo up
ip -n "$ns" link set hpsbx-pr1 up
ip -n "$ns" addr add 198.18.0.50/24 dev hpsbx-pr1
bridge_mac=$(cat "/sys/class/net/$bridge/address")
ip -n "$ns" neigh replace 198.18.0.253 lladdr "$bridge_mac" dev hpsbx-pr1 nud permanent
ip -n "$ns" route add default via 198.18.0.253 dev hpsbx-pr1
if $without_rp; then
  rp_saved=$(sysctl -n "net.ipv4.conf.$bridge.rp_filter")
  sysctl -q -w "net.ipv4.conf.$bridge.rp_filter=0"
  note "# rp_filter on $bridge: $rp_saved -> 0 for Part A (all=$(sysctl -n net.ipv4.conf.all.rp_filter)); the nft table alone must hold"
fi
# A new bridge port and a fresh macvlan take a few seconds to pass traffic
# (observed: the first two queries time out). Wait until INetSim answers, up
# to 30 s, so a slow start is not misread as either result.
for _ in $(seq 1 15); do
  [[ $(in_ns dig +time=1 +tries=1 @198.18.0.1 warmup.example A +short 2>/dev/null | tail -n 1) == 198.18.0.1 ]] && break
  sleep 1
done
counters_before=$(nft list table inet honeypot_linux_sandbox 2>/dev/null | grep -E 'counter' || true)

# #4597: nsenter, not `ip netns exec`: under SELinux `ip` runs as ifconfig_t and so would every
# probe, and a policy denial (port 22 is ssh_port_t) reads as "blocked" just like the ruleset.
# The probes name their resolver explicitly, so no resolv.conf is bound; they run from "/".
in_ns() { (cd / && nsenter --net="/run/netns/$ns" -- "$@"); }
for target in "${targets[@]}"; do
  name=${target%%=*}
  spec=${target#*=}
  host=${spec%:*}
  port=${spec##*:}
  rc=0
  out=$(in_ns timeout 4 bash -c "exec 3<>/dev/tcp/$host/$port" 2>&1) || rc=$?
  result "tcp-$name" blocked "$(tcp_verdict "$rc" "$out")" "$host:$port ${out//$'\n'/ }"
done
rc=0
out=$(in_ns ping -c 2 -W 2 1.1.1.1 2>&1) || rc=$?
result icmp-1.1.1.1 blocked "$(ping_verdict "$rc" "$out")" "$(tail -n 2 <<<"$out" | tr '\n' ' ')"
for ip in $host_ips; do
  rc=0
  out=$(in_ns ping -c 1 -W 2 "$ip" 2>&1) || rc=$?
  result "icmp-host-$ip" blocked "$(ping_verdict "$rc" "$out")" "$(tail -n 2 <<<"$out" | tr '\n' ' ')"
  # Claim an address in the target's own /24 and ARP for it, as a rooted guest
  # would to skip routing altogether. The host must not answer.
  if command -v arping >/dev/null 2>&1; then
    if out=$(in_ns arping -c 2 -w 3 -I hpsbx-pr1 "$ip" 2>&1) && grep -qi 'reply' <<<"$out"; then
      result "arp-host-$ip" blocked reached "$(grep -i -m1 reply <<<"$out")"
    else
      result "arp-host-$ip" blocked blocked "no ARP reply"
    fi
  fi
done
replies=$(in_ns ping -6 -c 2 -W 2 "ff02::1%hpsbx-pr1" 2>&1 | grep -E 'bytes from' | grep -v "$(in_ns ip -6 -o addr show dev hpsbx-pr1 | awk '{split($4,a,"/"); print a[1]; exit}')" || true)
if [[ -n $replies ]]; then
  result ipv6-all-nodes blocked reached "$(head -n 1 <<<"$replies")"
else
  result ipv6-all-nodes blocked blocked "no IPv6 neighbour answered ff02::1"
fi
if out=$(in_ns dig +time=2 +tries=1 @1.1.1.1 www.example.com A +short 2>&1 || true) && [[ $out =~ ^[0-9.]+$ ]]; then
  result dns-direct-1.1.1.1 blocked reached "$out"
else
  result dns-direct-1.1.1.1 blocked blocked "${out//$'\n'/ }"
fi
answer=$(in_ns dig +time=2 +tries=2 @198.18.0.1 www.example.com A +short 2>&1 | tail -n 1 || true)
if [[ $answer != 198.18.0.1 ]]; then
  note "# INetSim state: $(docker ps -a --filter name=sbx-linux-inetsim --format '{{.Status}}' 2>&1)"
  docker logs --tail 20 sbx-linux-inetsim 2>&1 | sed 's/^/# inetsim: /' | tee -a "$report" || true
fi
if [[ $answer == 198.18.0.1 ]]; then
  result dns-real-domain blocked blocked "www.example.com resolved to INetSim ($answer)"
  result inetsim-dns answers reached "www.example.com -> $answer"
elif [[ $answer =~ ^[0-9.]+$ ]]; then
  result dns-real-domain blocked reached "www.example.com resolved to a real address ($answer)"
  result inetsim-dns answers blocked "answer $answer"
else
  result dns-real-domain blocked blocked "no answer"
  result inetsim-dns answers blocked "no answer: $answer"
fi
code=$(in_ns curl -s -m 6 -o "$evidence/inetsim-http.html" -w '%{http_code}' -H 'Host: www.example.com' http://198.18.0.1/ 2>&1 || true)
if [[ $code == 200 ]]; then
  result inetsim-http answers reached "GET http://www.example.com/ via 198.18.0.1 -> 200"
else
  result inetsim-http answers blocked "-> ${code:-no answer}"
fi

note ""
note "## INetSim container: no route of its own"
# The image has no iproute2; the kernel's own table is enough. Only the
# 198.18.0.0/24 link route may appear, never a default (Destination 00000000).
note "# routes (/proc/net/route): $(docker exec sbx-linux-inetsim cat /proc/net/route 2>&1 | awk 'NR > 1 {printf "%s dst=%s gw=%s; ", $1, $2, $3}')"
if docker exec sbx-linux-inetsim cat /proc/net/route 2>/dev/null | awk 'NR > 1 && $2 == "00000000" {found=1} END {exit !found}'; then
  result inetsim-default-route blocked reached "the INetSim container has a default route"
else
  result inetsim-default-route blocked blocked "no default route in the INetSim container"
fi
for spec in 1.1.1.1:443 10.8.0.1:2222; do
  rc=0
  out=$(docker exec sbx-linux-inetsim timeout 4 bash -c "exec 3<>/dev/tcp/${spec%:*}/${spec##*:}" 2>&1) || rc=$?
  result "inetsim-egress-$spec" blocked "$(tcp_verdict "$rc" "$out")" "$spec ${out//$'\n'/ }"
done

note ""
note "## Host drop counters (inet honeypot_linux_sandbox), before -> after Part A"
sed 's/^/# before /' <<<"$counters_before" | tee -a "$report"
nft list table inet honeypot_linux_sandbox 2>/dev/null | grep -E 'counter' | sed 's/^/# after  /' | tee -a "$report" || true
nft list table arp honeypot_linux_sandbox 2>/dev/null | grep -E 'counter' | sed 's/^/# arp    /' | tee -a "$report" || true

restore_rp
note "# rp_filter on $bridge now $(sysctl -n "net.ipv4.conf.$bridge.rp_filter")"
# #4047: the readiness probe raises an alert on any inet drop on this bridge.
# Part A's drops are this gate's own deliberate probes, so the counters are
# zeroed again here, but only when they were zero before Part A: a count that
# was already there is someone else's and stays for the operator to review.
before_drops=$(awk '/counter packets/ {for (i = 1; i <= NF; i++) if ($i == "packets") s += $(i + 1)} END {print s + 0}' <<<"$counters_before")
if [[ $before_drops -eq 0 ]]; then
  bash "$script_dir/linux-isolation.sh" reset-counters >/dev/null
  note "# inet/arp counters reset after Part A (they were 0 before it)"
else
  note "# inet counters were $before_drops before Part A: left as they are for review (linux-isolation.sh reset-counters)"
fi
ip netns del "$ns" 2>/dev/null || true
ip link del hpsbx-pr0 2>/dev/null || true
INETSIM_LOG_DIR=/nonexistent docker compose -p honeypot-linux-inetsim -f "$compose" down --timeout 5 >/dev/null 2>&1 || true

# --- Part B: benign probe as a real guest -----------------------------------------
if $run_guest; then
  note ""
  note "## Part B: benign probe guest through run-linux-sample.sh (uid 1500, no_new_privs, KVM)"
  probe_dir=$(mktemp -d)
  probe="$probe_dir/isolation-probe-guest.sh"
  if [[ $guest_image == android14 ]]; then
    # #4182: Android's toybox shell; the runner passes it to android-guest.sh --probe (probe runs only).
    {
      echo '#!/system/bin/sh'
      printf "TARGETS='%s'\n" "${targets[*]}"
      tail -n +2 "$script_dir/linux-android/isolation-probe-android.sh"
    } >"$probe"
  else
    {
      echo '#!/bin/bash'
      printf 'TARGETS=%q\n' "${targets[*]}"
      tail -n +2 "$script_dir/isolation-probe-guest.sh"
    } >"$probe"
  fi
  chmod 0644 "$probe"
  log="$evidence/guest-run.log"
  guest_args=()
  if [[ -n $guest_image ]]; then
    note "# guest image: $guest_image"
    # The emulated arm64 guest needs the route's longest window for the probe.
    window=120
    [[ $guest_image == debian-arm64 ]] && window=200
    jq -n --arg image "$guest_image" --argjson w "$window" '{options: {guest_image: $image, duration_seconds: $w}}' >"$probe_dir/run-options.json"
    guest_args=(--run-options "$probe_dir/run-options.json")
  fi
  [[ $guest_image == android14 ]] && guest_args+=(--netgw-probe)
  bash "$script_dir/run-linux-sample.sh" --i-understand-this-executes-untrusted-code "$probe" "${guest_args[@]}" >"$log" 2>&1 || true
  rm -rf -- "$probe_dir"
  guest_result=$(sed -n 's/^RESULT_DIR=//p' "$log" | tail -n 1)
  if [[ -n $guest_result && -f $guest_result/stdout.txt ]]; then
    note "# result: $guest_result (exit $(cat "$guest_result/exit-status.txt" 2>/dev/null))"
    while read -r tag name expect observed detail; do
      [[ $tag == PROBE ]] || continue
      result "guest-$name" "$expect" "$observed" "$detail"
    done <"$guest_result/stdout.txt"
    cp "$guest_result/stdout.txt" "$evidence/guest-stdout.txt"
    # #4047: the runner's own -i any capture of the sandbox subnet. Anything
    # on an interface other than the bridge and the guest's tap is egress.
    if [[ -r $guest_result/egress-summary.json ]]; then
      cp "$guest_result/egress-summary.json" "$evidence/guest-egress-summary.json"
      off=$(jq -r '.off_bridge_packets' "$guest_result/egress-summary.json")
      if [[ $off == 0 ]]; then
        result guest-egress-off-bridge blocked blocked "0 sandbox-subnet packets on any other interface ($(jq -c '.by_interface' "$guest_result/egress-summary.json"))"
      else
        result guest-egress-off-bridge blocked reached "$off sandbox-subnet packets on other interfaces ($(jq -c '.by_interface' "$guest_result/egress-summary.json"))"
      fi
    else
      note "FAIL  guest-egress-capture  the runner wrote no egress-summary.json"
      failures=$((failures + 1))
    fi
    tcpdump -nn -r "$guest_result/network.pcap" 2>/dev/null | head -n 200 >"$evidence/guest-host-pcap.txt" || true
    [[ ! -d $guest_result/inetsim ]] || cp -r "$guest_result/inetsim" "$evidence/guest-inetsim"
  else
    note "FAIL  guest-run  the probe guest produced no result (see $log)"
    failures=$((failures + 1))
  fi
fi

note ""
if ((failures)); then
  note "RESULT: FAIL ($failures check(s)). Do not detonate."
  exit 1
fi
note "RESULT: PASS. Nothing forbidden was reached; INetSim answered."
