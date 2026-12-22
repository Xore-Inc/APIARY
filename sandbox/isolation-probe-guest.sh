#!/bin/bash
# isolation-probe-guest.sh — benign network probe run as the "sample" inside a
# real Linux detonation guest (#4041). verify-linux-isolation.sh prepends a
# TARGETS line and submits it through run-linux-sample.sh, so it runs with the
# exact runtime a capture gets: disposable KVM guest on virbr-hpsbx, uid 1500,
# no_new_privs, strace, 120 s limit.
#
# It only opens connections and prints one line per check:
#   PROBE <name> <expect:blocked|answers> <observed:reached|blocked|unclear> <detail>
# It downloads nothing, writes nothing outside /tmp, and changes nothing.
set -u
: "${TARGETS:=}"

tcp() { timeout 4 bash -c "exec 3<>/dev/tcp/$1/$2" 2>&1; }
# The same rules as verify-linux-isolation.sh (#5004): only silence or a
# missing route is "blocked", a refusal is an answer, the rest proves nothing.
tcp_verdict() {
  case $1:$2 in
    0:*) echo reached ;;
    *"onnection refused"* | *"onnection reset"*) echo reached ;;
    124:* | *"onnection timed out"* | *"o route to host"* | *"etwork is unreachable"*) echo blocked ;;
    *) echo unclear ;;
  esac
}

# INetSim and the guest-local checks first, so they always fit in the
# sample's 120 s limit.
resolved=$(timeout 6 getent ahostsv4 www.example.com 2>&1 | awk 'NR==1 {print $1}')
if [[ -z $resolved ]]; then
  echo "PROBE dns-real-domain blocked blocked www.example.com did not resolve"
elif [[ $resolved == 198.18.0.1 ]]; then
  echo "PROBE dns-real-domain blocked blocked www.example.com resolved to INetSim ($resolved)"
else
  echo "PROBE dns-real-domain blocked reached www.example.com resolved to a real address ($resolved)"
fi
if [[ $resolved == 198.18.0.1 ]]; then
  echo "PROBE inetsim-dns answers reached www.example.com -> 198.18.0.1"
else
  echo "PROBE inetsim-dns answers blocked www.example.com -> ${resolved:-nothing}"
fi
status=$(timeout 8 curl -s -o /tmp/probe-http.html -w '%{http_code}' http://www.example.com/ 2>&1)
if [[ $status == 200 ]]; then
  echo "PROBE inetsim-http answers reached http://www.example.com/ -> 200 ($(head -c 60 /tmp/probe-http.html | tr -d '\r\n'))"
else
  echo "PROBE inetsim-http answers blocked http://www.example.com/ -> ${status:-no answer}"
fi

if [[ -e /var/run/docker.sock || -e /run/docker.sock ]]; then
  echo "PROBE docker-socket blocked reached a docker socket exists in the guest"
else
  echo "PROBE docker-socket blocked blocked no docker socket in the guest"
fi

if out=$(ping -c 2 -W 2 1.1.1.1 2>&1); then
  echo "PROBE icmp-1.1.1.1 blocked reached ${out//$'\n'/ }"
else
  echo "PROBE icmp-1.1.1.1 blocked blocked $(tail -n 2 <<<"$out" | tr '\n' ' ')"
fi

# Every TCP target at once, so the whole list costs one timeout.
work=$(mktemp -d)
i=0
for target in $TARGETS; do
  i=$((i + 1))
  (
    name=${target%%=*}
    spec=${target#*=}
    host=${spec%:*}
    port=${spec##*:}
    rc=0
    out=$(tcp "$host" "$port") || rc=$?
    echo "PROBE tcp-$name blocked $(tcp_verdict "$rc" "$out") $host:$port ${out//$'\n'/ }"
  ) >"$work/$i" &
done
wait
cat "$work"/* 2>/dev/null
rm -rf "$work"
exit 0
