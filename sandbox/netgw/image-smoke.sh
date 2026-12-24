#!/usr/bin/env bash
# image-smoke.sh: behavioural smoke test of the two sandbox gateway images, run before an
# image is pinned or promoted (#4363). The static gates cannot see what a long-running gateway
# does after its first minute; this starts each image the way netgw.py does (same user, capabilities,
# pids and memory limits, no network) and checks what the network modes rely on:
#
#   inetsim  the DNS service answers a burst larger than the pids limit over UDP and over TCP, keeps
#            its query children bounded under a flood (#4646: ~140 at once once ran the container out
#            of memory), answers again afterwards, and leaves no defunct processes (the trixie Net::DNS
#            patch once left one per query, so the resolver died after ~220 queries);
#   netgw    the Tor client, dnsmasq (the logged resolver) and mitmproxy start, dnsmasq answers, the
#            unprivileged accounts exist, and the addon reads a malformed server certificate.
#
# Needs only docker (the containers have no network). It is the check the Containers workflow and
# sandbox-gateway-images.yml run on every change to either Dockerfile, including the base-image loop's
# re-pin PRs, and the first step of sandbox/rebuild-netgw-images.sh.
#
# Usage: image-smoke.sh [--inetsim IMAGE] [--netgw IMAGE] [--queries N]
set -euo pipefail

inetsim=honeypot-sandbox-inetsim:local
netgw=honeypot-sandbox-netgw:local
queries=600
while (($#)); do
  case $1 in
    --inetsim)
      inetsim=${2:?}; shift
      ;;
    --netgw)
      netgw=${2:?}; shift
      ;;
    --queries)
      queries=${2:?}; shift
      ;;
    -h | --help)
      sed -n '2,19p' "$0"; exit 0
      ;;
    *)
      echo "image-smoke: unknown argument $1" >&2; exit 2
      ;;
  esac
  shift
done

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
work=$(mktemp -d)
name="sbx-image-smoke-$$"
fails=0
cleanup() {
  docker rm -f "$name" >/dev/null 2>&1 || true
  rm -rf -- "$work"
}
trap cleanup EXIT

pass() { echo "PASS  $*"; }
fail() {
  echo "FAIL  $*"
  fails=$((fails + 1))
}

echo "## inetsim image $inetsim"
cat >"$work/inetsim.conf" <<'CONF'
service_bind_address  0.0.0.0
service_run_as_user   root
start_service dns
dns_default_ip        10.10.10.1
dns_bind_port         53
start_service dummy_tcp
start_service dummy_udp
dummy_bind_port       1
CONF
chmod 0644 "$work/inetsim.conf"
# The gateway container's flags (netgw.py start_holder), minus the namespace and mounts.
docker run -d --name "$name" --init --network none --cap-drop ALL --cap-add NET_BIND_SERVICE --cap-add SETUID --cap-add SETGID \
  --security-opt no-new-privileges:true --pids-limit 256 --memory 512m --cpus 1.0 \
  -v "$work/inetsim.conf:/etc/inetsim/inetsim.conf:ro" -v "$here/dns-burst.pl:/dns-burst.pl:ro" "$inetsim" >/dev/null
ready=0
for _ in $(seq 1 30); do
  if docker exec "$name" perl /dns-burst.pl 1 1 udp 2>/dev/null | grep -q '^1 1$'; then
    ready=1; break
  fi
  sleep 1
done
if [ "$ready" = 1 ]; then pass "dns-answers-a-first-query"; else
  fail "dns-answers-a-first-query (INetSim DNS never came up)"
  docker logs "$name" 2>&1 | tail -20
fi
if [ "$ready" = 1 ]; then
  for proto in udp tcp udp; do
    out=$(docker exec "$name" perl /dns-burst.pl "$queries" 4 "$proto" 2>&1 | tail -1)
    answered=${out%% *}
    sent=${out##* }
    if [[ $answered =~ ^[0-9]+$ && $sent =~ ^[0-9]+$ && $answered -ge $((sent * 99 / 100)) && $sent -gt 256 ]]; then
      pass "dns-burst-$proto ($answered/$sent answered, pids limit 256)"
    else
      fail "dns-burst-$proto (${out:-no output})"
    fi
  done
  # #4646: a flood (queries sent without waiting, the way a guest's burst of reverse lookups
  # arrives) once ran ~140 DNS children at once on the container's one CPU, each a copy of
  # INetSim's Perl process, until the 512 MiB limit's OOM killer ended INetSim. The patched
  # listeners answer in-process past 32 children: count the DNS processes while it floods.
  docker exec "$name" sh -c 'm=0; for _ in $(seq 1 120); do n=$(ps -eo comm | grep -c "^inetsim_dns"); [ "$n" -gt "$m" ] && m=$n; sleep 0.1; done; echo "$m"' >"$work/dns-peak.txt" 2>&1 &
  peak_pid=$!
  out=$(docker exec "$name" perl /dns-burst.pl "$queries" 4 flood 2>&1 | tail -1)
  wait "$peak_pid" || true
  peak=$(tail -1 "$work/dns-peak.txt")
  # 32 children plus the UDP and the TCP listener.
  if [[ $peak =~ ^[0-9]+$ && $peak -ge 1 && $peak -le 34 ]]; then
    pass "dns-flood-children-bounded (peak $peak DNS processes, ${out:-?} answered/sent)"
  else
    fail "dns-flood-children-bounded (peak ${peak:-?} DNS processes, limit 34; ${out:-no output})"
  fi
  oom=$(docker inspect -f '{{.State.OOMKilled}} {{.State.Running}}' "$name" 2>&1)
  if [ "$oom" = "false true" ]; then pass "dns-flood-no-oom"; else fail "dns-flood-no-oom (OOMKilled/Running: $oom)"; fi
  out=$(docker exec "$name" perl /dns-burst.pl 1 1 udp 2>&1 | tail -1)
  if [ "$out" = "1 1" ]; then pass "dns-answers-after-the-bursts"; else fail "dns-answers-after-the-bursts (${out:-no output})"; fi
  sleep 1
  zombies=$(docker exec "$name" sh -c "ps -eo stat | grep -c '^Z' || true" 2>&1 | tail -1)
  if [ "$zombies" = 0 ]; then pass "dns-leaves-no-zombie-processes"; else fail "dns-leaves-no-zombie-processes ($zombies defunct)"; fi
fi
docker rm -f "$name" >/dev/null 2>&1 || true

echo "## netgw image $netgw"
if docker run --rm --network none --read-only --tmpfs /tmp --user 65534:65534 --pids-limit 64 --memory 256m --entrypoint sh "$netgw" -c '
  set -e
  tor --version | head -1
  /opt/mitm/bin/mitmdump --version | head -1
  test -r /opt/netgw/mitm-addon.py
  dnsmasq --version | head -1
  id -u mitm | grep -qx 1100
  id -u sbxdns | grep -qx 1101
' >"$work/netgw-tools.txt" 2>&1; then
  pass "netgw-tools-run ($(tr '\n' ';' <"$work/netgw-tools.txt" | cut -c1-160))"
else
  fail "netgw-tools-run"
  cat "$work/netgw-tools.txt"
fi
# A server writes its own certificate: one cryptography cannot parse (here an empty
# subjectAltName) must not end the handshake with the guest (mitm-addon.py).
cat >"$work/bad-cert-probe.py" <<'PY'
import runpy
from mitmproxy import certs
runpy.run_path("/opt/netgw/mitm-addon.py")
cert = certs.Cert.from_pem(b"""-----BEGIN CERTIFICATE-----
MIICxTCCAa2gAwIBAgIUMNtt9shJ/c23kbmMAmyQkBQvZL8wDQYJKoZIhvcNAQEL
BQAwFTETMBEGA1UEAwwKYzIuZXhhbXBsZTAeFw0yNjEyMjMwNDM0MjBaFw0yNzAx
MjMwNDM0MjBaMBUxEzARBgNVBAMMCmMyLmV4YW1wbGUwggEiMA0GCSqGSIb3DQEB
AQUAA4IBDwAwggEKAoIBAQCmot8ExvLM/muPVa/0iB2OCpmquFQVEXnV5qsYWEn6
rASGepqzLGb51AwEM7KgXethx1D4d9NVLkIyxaUd39TNiav4IMZd+nfE1uxJ01ov
hYk3FX84RqJ7o66oPuNzvqyHcLBL2mBPvKv0TlvPqT0CI7PevYkj9wxDLN8xhcsV
FirlKFlhTnVXBMq/DcAEMMLq2Z5rBoZrsDlF5OOZ7gA4GeAjPm+OZefsvTUXnMxl
ic9FBQkOAPyUkAawnokIsbtJjXosRMJleLYxNbyuxluEPvXCzqcmQCeBm+B/W35e
vLgWTw06bigXOM+e2qJ+A7tE5tJimw5VgjALAl+L6J11AgMBAAGjDTALMAkGA1Ud
EQQCMAAwDQYJKoZIhvcNAQELBQADggEBAJZKmD2QGSmW/yfCq28NFsHedfeu/f5d
csm7IEz5Pi0ovLLPSV6Bx/4XpxmgMxudGWckHDlkGzmB2avZf/QWrhX3Krfqhkrk
Pi+9VY6mBg1PtMsU/TxvqgmbsDROEY840bUg/9SFGHrBD7Mi3x7V5JtxMdJbIK7N
CMbicDkWy1PyliZmQ6i+AuwXtrykwwWjBcWqXUThYgk/iLlN2DGv9BY4Ohdc1Hl5
0sBCs+5k3bOk94IxoJbkO9GD48zKNLeD+E+c5N73f/lRnnt1Prg8TWTEAlKdTWHi
Hy8orQ13iwOc9D5ZhlU5DFK3Z/6b3ICZ/m/0zDbSmXgIYcDyt1rIZzg=
-----END CERTIFICATE-----
""")
assert cert.cn == "c2.example"
assert list(cert.altnames) == []
assert cert.crl_distribution_points == []
PY
if docker run --rm --network none --read-only --tmpfs /tmp --user 65534:65534 --pids-limit 64 --memory 256m \
  -v "$work/bad-cert-probe.py:/probe.py:ro" --entrypoint /opt/mitm/bin/python "$netgw" -I /probe.py >"$work/bad-cert.txt" 2>&1; then
  pass "netgw-mitm-reads-a-malformed-server-certificate"
else
  fail "netgw-mitm-reads-a-malformed-server-certificate"
  cat "$work/bad-cert.txt"
fi
cat >"$work/dnsmasq-probe.py" <<'PY'
import socket, struct, sys
q = struct.pack(">HHHHHH", 7, 0x0100, 1, 0, 0, 0) + b"\x05probe\x07example\x00" + struct.pack(">HH", 1, 1)
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
s.sendto(q, ("127.0.0.1", 5353))
data = s.recv(512)
sys.exit(0 if data.endswith(bytes([10, 1, 2, 3])) else 1)
PY
if docker run --rm --network none --read-only --tmpfs /tmp --user "1101:1101" --pids-limit 64 --memory 256m \
  -v "$work/dnsmasq-probe.py:/probe.py:ro" --entrypoint sh "$netgw" -c '
  dnsmasq --keep-in-foreground --no-resolv --no-hosts --listen-address=127.0.0.1 --port=5353 --address=/probe.example/10.1.2.3 --pid-file=/tmp/dnsmasq.pid &
  for i in 1 2 3 4 5 6 7 8 9 10; do python3 /probe.py && exit 0; sleep 1; done
  exit 1' >"$work/dnsmasq.txt" 2>&1; then
  pass "netgw-dnsmasq-answers"
else
  fail "netgw-dnsmasq-answers"
  cat "$work/dnsmasq.txt"
fi

echo
if [ "$fails" -eq 0 ]; then echo "image-smoke: PASS"; else
  echo "image-smoke: FAIL ($fails)"; exit 1
fi
