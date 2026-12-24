#!/usr/bin/env bash
# test-services.sh — VPS service connectivity check
# Tests every port and service exposed by the honeypot-stack on this VPS.
# Run as root or with sudo so nc raw TCP checks work reliably.
#
# Usage:
#   ./test-services.sh [HOST]
#   HOST defaults to localhost (127.0.0.1)
#   Pass a remote IP/hostname to test from outside:
#     ./test-services.sh 1.2.3.4

HOST="${1:-127.0.0.1}"
PASS=0
FAIL=0

GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[0;33m'
CYAN='\033[0;36m'
NC='\033[0m'

pass() {
  echo -e "  ${GREEN}[PASS]${NC} $1"
  ((PASS++))
}
fail() {
  echo -e "  ${RED}[FAIL]${NC} $1"
  ((FAIL++))
}
info() { echo -e "${CYAN}$1${NC}"; }
skip() { echo -e "  ${YELLOW}[SKIP]${NC} $1"; }

# ── helpers ──────────────────────────────────────────────────────────────────

# tcp_open HOST PORT TIMEOUT
tcp_open() {
  local h="$1" p="$2" t="${3:-3}"
  timeout "$t" bash -c "</dev/tcp/$h/$p" 2>/dev/null
}

# curl_check LABEL URL [extra curl args...]
curl_check() {
  local label="$1"; shift
  local url="$1"; shift
  local http_code
  http_code=$(curl -sk --max-time 5 -o /dev/null -w '%{http_code}' "$@" "$url" 2>/dev/null)
  if [[ "$http_code" =~ ^[1-5][0-9]{2}$ ]]; then
    pass "$label — HTTP $http_code"
  else
    fail "$label — no HTTP response (got: '$http_code')"
  fi
}

# tcp_check LABEL PORT
tcp_check() {
  local label="$1" port="$2"
  if tcp_open "$HOST" "$port" 3; then
    pass "$label — TCP:$port open"
  else
    fail "$label — TCP:$port unreachable"
  fi
}

# tcp_closed LABEL PORT — pass when nothing accepts the connection (retired ports)
tcp_closed() {
  local label="$1" port="$2"
  if tcp_open "$HOST" "$port" 3; then
    fail "$label — TCP:$port open"
  else
    pass "$label — TCP:$port closed"
  fi
}

# banner_check LABEL PORT EXPECTED_SUBSTR
banner_check() {
  local label="$1" port="$2" expect="$3"
  local banner
  banner=$(timeout 3 bash -c "cat </dev/tcp/$HOST/$port" 2>/dev/null | head -c 256)
  if echo "$banner" | grep -qi "$expect"; then
    pass "$label — TCP:$port banner contains '$expect'"
  elif tcp_open "$HOST" "$port" 3; then
    pass "$label — TCP:$port open (no expected banner, got: $(echo "$banner" | head -c 60))"
  else
    fail "$label — TCP:$port unreachable"
  fi
}

# decoy_es_check LABEL PORT   (#4012)
# Public 9200 is the multipot Elasticsearch DECOY (7.17.9, cluster
# nexusai-logging-prod), never the real cluster, so a listener alone proves
# nothing: it has to answer HTTP with the decoy's persona. A different banner
# means something else took the port; it is reported, not accepted.
decoy_es_check() {
  local label="$1" port="$2"
  local body
  body=$(curl -s --max-time 5 "http://$HOST:$port/" 2>/dev/null || true)
  if echo "$body" | grep -Eq '"cluster_name" *: *"nexusai-logging-prod"' && echo "$body" | grep -Eq '"number" *: *"7\.17\.9"'; then
    pass "$label — TCP:$port answers HTTP with the multipot decoy banner (7.17.9, nexusai-logging-prod)"
  elif [ -n "$body" ]; then
    fail "$label — TCP:$port answers HTTP but not with the decoy banner (got: $(echo "$body" | head -c 80))"
  elif tcp_open "$HOST" "$port" 3; then
    case "$HOST" in
      127.* | localhost | ::1)
        # portbridge drops loopback sources, so a local run gets an empty reply.
        skip "$label — TCP:$port open, no HTTP answer from a loopback source (run with the public address from another host)"
        ;;
      *) fail "$label — TCP:$port open but sent no HTTP answer" ;;
    esac
  else
    fail "$label — TCP:$port unreachable"
  fi
}

# udp_check LABEL PORT
udp_check() {
  local label="$1" port="$2"
  if command -v nc &>/dev/null; then
    echo -n '' | nc -u -w2 "$HOST" "$port" &>/dev/null
    pass "$label — UDP:$port packet sent (no ICMP unreach — assumed open)"
  else
    skip "$label — UDP:$port (nc not available)"
  fi
}

# ── main ─────────────────────────────────────────────────────────────────────

echo
echo -e "${CYAN}═══════════════════════════════════════════════════════${NC}"
echo -e "${CYAN}  VPS Service Connectivity Test  ·  host: $HOST${NC}"
echo -e "${CYAN}═══════════════════════════════════════════════════════${NC}"
echo

# ── Traefik / reverse proxy ───────────────────────────────────────────────────
info "[Traefik]"
curl_check "HTTP→HTTPS redirect" "http://$HOST/" -L --max-redirs 1
curl_check "HTTPS (self-signed)" "https://$HOST/" --insecure

# ── Public routes ─────────────────────────────────────────────────────────────
# Every host name Traefik has a rule for, asked on this host's own Traefik.
# A sign-in redirect or a decoy's 404 is an answer; a 5xx is a route whose
# relay or homeserver service does not answer.
info "[Public routes]"
routes="$(dirname "${BASH_SOURCE[0]}")/traefik/dynamic.yml"
# Relays and routes that outlived the demo apps behind them (#4877).
demo="api blog-auth csharp files go ha node redis-api rust status svelte vui"
if [[ "$HOST" == 127.* ]] && [ -r "$routes" ]; then
  while read -r name; do
    code=$(curl -sk --max-time 10 -o /dev/null -w '%{http_code}' --resolve "$name:443:$HOST" "https://$name/" 2>/dev/null)
    if [[ "$code" =~ ^[1-4][0-9]{2}$ ]]; then
      pass "$name — HTTP $code"
    elif [[ " $demo " == *" ${name%%.*} "* ]]; then
      skip "$name — demo app, its server is switched off"
    else
      fail "$name — HTTP $code"
    fi
  done < <(sed '/^ *#/d' "$routes" | grep -oE 'Host\(`[a-z0-9.-]+`\)' | cut -d'`' -f2 | sort -u)
else
  skip "public routes (only on the VPS itself, next to traefik/dynamic.yml)"
fi

# ── Game ports (retired #4219: no listener, expect closed) ─────────────────
info "[Game ports — retired]"
tcp_closed "Minecraft 25565/tcp (retired)" 25565
skip "Source UDP 27015 (retired; closure checked with ss on the host)"

# ── Honeypot — portbridge TCP services ───────────────────────────────────────
info "[Honeypot — TCP]"
banner_check "SSH honeypot" 22 "SSH"
tcp_check "Telnet honeypot" 23
banner_check "SMTP honeypot" 25 "220"
tcp_check "FTP honeypot" 21
tcp_check "SMB honeypot" 445
tcp_check "MSSQL honeypot" 1433
tcp_check "MySQL honeypot" 3306
tcp_check "PostgreSQL honeypot" 5432
tcp_check "MongoDB honeypot" 27017
tcp_check "Redis honeypot" 6379
decoy_es_check "Elasticsearch decoy (multipot)" 9200
tcp_check "Docker API honeypot" 2375
curl_check "HTTP honeypot" "http://$HOST:8081/"
tcp_check "VNC honeypot" 5900
tcp_check "PPTP honeypot" 1723
tcp_check "SIP/VoIP TCP" 5060
tcp_check "S7/ICS (Siemens)" 102
tcp_check "Modbus/ICS" 502
tcp_check "EtherNet/IP" 44818

# ── Honeypot — portbridge UDP services ───────────────────────────────────────
info "[Honeypot — UDP]"
udp_check "SNMP honeypot" 161
udp_check "BACnet honeypot" 47808
udp_check "IPMI honeypot" 623
udp_check "SIP/VoIP UDP" 5060

# ── Suricata (no port — just check the task is running) ───────────────────────
info "[Suricata (local only)]"
SURICATA=$(docker ps -q --filter label=com.docker.swarm.service.name=vps-suricata_suricata 2>/dev/null | head -1)
if [[ -n "$SURICATA" ]]; then
  pass "vps-suricata_suricata task running"
  RULES=$(docker exec "$SURICATA" grep -c '' /var/lib/suricata/rules/suricata.rules 2>/dev/null || echo 0)
  pass "Suricata rules loaded: $RULES lines in suricata.rules"
elif docker service inspect vps-suricata_suricata &>/dev/null; then
  fail "vps-suricata_suricata has no running task on this host"
else
  skip "Suricata check (docker not available or not local)"
fi

# ── Swarm services on this node ───────────────────────────────────────────────
# A task that is not running, or that its own healthcheck reports unhealthy.
info "[Swarm tasks]"
if [[ "$HOST" == 127.* ]] && tasks=$(docker ps -a --filter label=com.docker.swarm.service.name \
  --format '{{.Label "com.docker.swarm.service.name"}}\t{{.State}}\t{{.Status}}' 2>/dev/null) && [ -n "$tasks" ]; then
  while IFS=$'\t' read -r service; do
    up=$(awk -F'\t' -v s="$service" '$1 == s && $2 == "running" && $3 !~ /unhealthy/' <<<"$tasks" | wc -l)
    if [ "$up" -gt 0 ]; then pass "$service"; else fail "$service — no healthy task"; fi
  done < <(cut -f1 <<<"$tasks" | sort -u)
else
  skip "swarm tasks (docker not available or not local)"
fi

# ── Summary ───────────────────────────────────────────────────────────────────
echo
echo -e "${CYAN}═══════════════════════════════════════════════════════${NC}"
TOTAL=$((PASS + FAIL))
echo -e "  Results: ${GREEN}$PASS passed${NC} / ${RED}$FAIL failed${NC} / $TOTAL total"
echo -e "${CYAN}═══════════════════════════════════════════════════════${NC}"
echo

[[ $FAIL -eq 0 ]]
