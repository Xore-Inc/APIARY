#!/usr/bin/env bash
# Scheduled upstream feed sync (#4339), run by the apiary-feeds-*.timer units
# that scripts/install-upstream-feeds.sh installs on the homeserver.
#
#   daily      KEV, EPSS, MITRE release check, abuse.ch IOC exports, YARA-Forge;
#              YARA build + activate; the sandbox Suricata ruleset (#4369);
#              load into Elasticsearch
#   weekly     cvelistV5, NVD CVSS for the CVEs seen, Elastic / signature-base /
#              ReversingLabs YARA, SigmaHQ; Sigma build + activate; YARA build +
#              activate; load
#   sigma-run  the active Sigma queries over the newest event window
#   reputation (every 15 min) the reputation lookup queue: candidates (public
#              source IPs, payload hashes, DNS-decoy domains seen), one pass over
#              the per-provider queues (budgets, pacing, backoff), results into
#              apiary-knowledge-reputation-v1 (feeds-2, upstream-reputation-feeds.py)
#
# Downloads run on the host (internet, no Elasticsearch); compilation runs in
# the scanner image with no network (the scanner's own yara), conversion in the
# apiary-sigma image with no network; Elasticsearch is only reached from
# throwaway containers on the apiary-es overlay with the feed users' own
# credentials. A failed step is recorded in its source's status file (and from
# there in apiary-knowledge-meta-v1, where the freshness panel and alarm read
# it); the other steps still run, and the unit exits non-zero.
set -uo pipefail

mode="${1:?usage: apiary-feeds-run.sh daily|weekly|sigma-run|reputation}"
bin=/usr/local/libexec/apiary-feeds
knowledge=${APIARY_KNOWLEDGE_ROOT:-/var/lib/apiary/knowledge}
rules=${APIARY_RULES_ROOT:-/var/lib/apiary/rules}
es_ca=/etc/apiary/es-ca.crt
es_net=apiary-es
py_image=ghcr.io/xore-inc/base-python:3.15-alpine@sha256:31a5aef6af9db17f5ce5395e814538a765ad2bcbf9328c335444e3784bc72165
sigma_image=$(cat "$bin/sigma-image" 2>/dev/null || echo apiary-sigma:latest)
# The acceptance sample (#4339): WannaCry, matched by upstream rules on every build.
expect_sha=ca076102fad87da50fd422d479fd2c8f0ed5ec8466b6d4282a36c99b236b7354
sample_roots=(/var/lib/docker/volumes/dionaea-lib/_data/binaries /opt/stacks/apiary/logs/cowrie/downloads)
rc=0

log() { printf '%s apiary-feeds %s: %s\n' "$(date -u +%FT%TZ)" "$mode" "$*"; }
step() {
  log "$*"
  "$@" || {
    rc=2
    log "FAILED: $*"
  }
}
uks() { python3 -I "$bin/upstream-knowledge-sync.py" "$@"; }
urf() { python3 -I "$bin/upstream-rule-feeds.py" "$@"; }
urp() { python3 -I "$bin/upstream-reputation-feeds.py" "$@"; }

install -d -m 0755 "$knowledge" "$rules"
# daily and weekly never overlap (both build and activate the YARA set); a
# Sigma run that finds the previous one still going skips this slot.
if [ "$mode" = sigma-run ]; then
  exec 9>/run/apiary-sigma-run.lock
  flock -n 9 || {
    log "previous Sigma run still running, skipping"; exit 0
  }
elif [ "$mode" = reputation ]; then
  exec 9>/run/apiary-reputation.lock
  flock -n 9 || {
    log "previous reputation pass still running, skipping"; exit 0
  }
else
  exec 9>/run/apiary-feeds.lock
  flock 9
fi

es_run() { # es_run <user> <args...>: a throwaway container on the ES client network
  local user=$1; shift
  docker run --rm --user 0:0 --cap-drop ALL --read-only --security-opt no-new-privileges --network "$es_net" \
    --mount "type=bind,source=/etc/apiary/es-clients/$user.curlrc,target=/run/es.curlrc,readonly" \
    --mount "type=bind,source=$es_ca,target=/run/es-ca.crt,readonly" \
    -e ES_CURLRC=/run/es.curlrc -e ES_CA=/run/es-ca.crt "$@"
}

yara_build() {
  local image
  # The rules are tested with the YARA the live scanner runs (#5007).
  image=$(docker service inspect payload-analysis_yara-scanner --format '{{.Spec.TaskTemplate.ContainerSpec.Image}}') || {
    log "no swarm service payload-analysis_yara-scanner to take the YARA image from"
    return 1
  }
  urf benign-list | sed 's|^|/benign|' >"$rules/benign.txt" || return 1
  local mounts=(-v /usr/bin:/benign/usr/bin:ro -v /usr/sbin:/benign/usr/sbin:ro -v /usr/lib64:/benign/usr/lib64:ro)
  [ -d /opt/CAPEv2/analyzer/windows/bin ] && mounts+=(-v /opt/CAPEv2/analyzer/windows/bin:/benign/opt/CAPEv2/analyzer/windows/bin:ro)
  local args=() i=0
  for d in "${sample_roots[@]}"; do
    [ -d "$d" ] || continue
    mounts+=(-v "$d:/samples/$i:ro")
    args+=(--sample-root "/samples/$i")
    [ -f "$d/$expect_sha" ] && args+=(--expect "$expect_sha:/samples/$i/$expect_sha")
    i=$((i + 1))
  done
  local out
  out=$(docker run --rm --network none --user 0:0 --cap-drop ALL --cap-add DAC_READ_SEARCH --cap-add DAC_OVERRIDE \
    --security-opt no-new-privileges --entrypoint python3 \
    -v "$rules:$rules" -v "$bin:/opt/feeds:ro" -v "$rules/benign.txt:/benign.txt:ro" "${mounts[@]}" \
    "$image" -I /opt/feeds/upstream-rule-feeds.py yara-build --root "$rules" --benign-list /benign.txt "${args[@]}") || return 1
  printf '%s\n' "$out"
  local version
  version=$(printf '%s' "$out" | python3 -c 'import json,sys; print(json.loads(sys.stdin.read().splitlines()[-1])["version"])') || return 1
  urf yara-activate --root "$rules" --release "$version"
}

sigma_build() {
  local out version
  out=$(docker run --rm --network none --user 0:0 --cap-drop ALL --security-opt no-new-privileges \
    -v "$rules:$rules" -v "$bin:/opt/feeds:ro" "$sigma_image" /opt/feeds/upstream-rule-feeds.py sigma-build --root "$rules") || return 1
  printf '%s\n' "$out"
  version=$(printf '%s' "$out" | python3 -c 'import json,sys; print(json.loads(sys.stdin.read())["version"])') || return 1
  urf sigma-activate --root "$rules" --release "$version"
}

load() { # load [--status-only]
  install -d -m 0755 "$rules/status" "$knowledge/status"
  es_run apiary-knowledge-sync -v "$knowledge:/k:ro" -v "$rules/status:/rs:ro" -v "$bin:/opt/feeds:ro" \
    "$py_image" python3 -I /opt/feeds/upstream-knowledge-sync.py load --root /k --extra-status /rs "$@"
}

# The fleet's own addresses and domains (written by install-upstream-feeds.sh
# from the stacks' .env files) are mounted so the ES-side step applies the same
# "never look up our own" rule as the host-side one.
own_mounts=(-v /etc/apiary/feeds-own-ips:/etc/apiary/feeds-own-ips:ro -v /etc/apiary/feeds-own-domains:/etc/apiary/feeds-own-domains:ro)

rep_load() { # rep_load [--mode all|feeds|lookups|status]
  es_run apiary-knowledge-sync -v "$knowledge:/k:ro" -v "$bin:/opt/feeds:ro" "${own_mounts[@]}" \
    "$py_image" python3 -I /opt/feeds/upstream-reputation-feeds.py load --root /k "$@"
}

rep_candidates() {
  install -d -m 0755 "$knowledge/observed"
  es_run apiary-knowledge-sync -v "$knowledge/observed:/k" -v "$bin:/opt/feeds:ro" "${own_mounts[@]}" \
    "$py_image" python3 -I /opt/feeds/upstream-reputation-feeds.py candidates --root /k --out /k/candidates.json
}

nvd() {
  install -d -m 0755 "$knowledge/observed"
  es_run apiary-knowledge-sync -v "$knowledge/observed:/k" -v "$bin:/opt/feeds:ro" \
    "$py_image" python3 -I /opt/feeds/upstream-knowledge-sync.py observed --root /k --out /k/observed-cves.txt || return 1
  uks fetch --root "$knowledge" --sources nvd --nvd-ids "$knowledge/observed/observed-cves.txt"
}

suricata_status() {
  # The VPS rules refresh writes its outcome next to the Suricata logs, which
  # the homeserver mounts read-only (sshfs). Copied into a status row here.
  local f=/opt/stacks/apiary/logs/suricata/feeds/rules-refresh.json
  [ -r "$f" ] || return 0
  timeout 30 python3 -I - "$f" "$rules/status/suricata-et-open.json" <<'PY'
import json, os, sys
src, dst = sys.argv[1], sys.argv[2]
row = json.load(open(src))
out = {"source": "suricata-et-open", "kind": "ids-rules", "upstream": "Suricata ET Open + enabled sources (VPS suricata-update)",
       "status": row.get("status", "unknown"), "last_attempt_at": row.get("attempted_at", ""),
       "stale_after_hours": 18, "schedule": "every 6 h (VPS)", "version": row.get("rules_sha256", "")[:12],
       "upstream_release": row.get("rules_sha256", "")[:12], "counts": {"rules": row.get("rules", 0)},
       "last_error": row.get("error", ""), "licence": {"name": "per source (ET Open: MIT / GPLv2)", "url": "https://rules.emergingthreats.net/OPEN_download_instructions.html"},
       "loaded_in_engine": row.get("reloaded", False)}
# updated_at only moves on a successful refresh (the VPS script keeps the last
# good one through failed runs), so a failed run still shows when the rules were
# last good instead of "never" (#4791).
if row.get("updated_at"):
    out["synced_at"] = row["updated_at"]
os.makedirs(os.path.dirname(dst), exist_ok=True)
tmp = dst + ".tmp"
json.dump(out, open(tmp, "w"), indent=1, sort_keys=True)
os.replace(tmp, dst)
PY
}

sandbox_ids_rules() {
  # #4369: the sandbox runs' Suricata ruleset. suricata-update in the pinned
  # Suricata image with the VPS's sources and our sandbox rules, tested with
  # `suricata -T` (no network) before it is activated as a versioned release;
  # writes $rules/status/suricata-sandbox.json, which `load` publishes. Each run
  # records the release it used (sandbox/ids/sbx_ids.py).
  local ids=/usr/local/libexec/honeypot-sandbox/ids/sbx_ids.py
  [ -f "$ids" ] || {
    log "sandbox IDS not installed (sandbox/install-run-targets.sh), skipping"; return 0
  }
  SANDBOX_IDS_RULES="$rules/suricata-sandbox" APIARY_RULES_ROOT="$rules" timeout 2400 python3 -I "$ids" update-rules
}

case "$mode" in
  daily)
    step uks fetch --root "$knowledge" --sources cisa-kev,epss,mitre-attack,urlhaus,threatfox,malwarebazaar --attack-version latest
    step urf yara-fetch --root "$rules" --sources yara-forge
    step yara_build
    step suricata_status
    step sandbox_ids_rules
    step urp fetch --root "$knowledge" --sources all
    step load
    step rep_load --mode feeds
    ;;
  weekly)
    step uks fetch --root "$knowledge" --sources cvelistV5
    step nvd
    # All four: the build deduplicates signature-base and ReversingLabs
    # against YARA-Forge, so the weekly build must have it too.
    step urf yara-fetch --root "$rules" --sources yara-forge,elastic,signature-base,reversinglabs
    step urf sigma-fetch --root "$rules"
    step sigma_build
    step yara_build
    step suricata_status
    step load
    step rep_load --mode status
    ;;
  sigma-run)
    # The VPS refreshes the ET Open rules every 6 h but the daily run copied the
    # outcome only once a day, so the 18 h window lapsed before every copy (#4403).
    # This 15 min run copies it too, and load --status-only below publishes it.
    step suricata_status
    if [ -e "$rules/sigma/current" ]; then
      step es_run apiary-sigma-runner -v "$rules:$rules" -v "$bin:/opt/feeds:ro" "$sigma_image" \
        /opt/feeds/upstream-rule-feeds.py sigma-run --root "$rules"
      step load --status-only
    else
      log "no active Sigma release yet (the weekly run builds one)"
      step load --status-only
    fi
    ;;
  reputation)
    step rep_candidates
    step urp lookup --root "$knowledge" --candidates "$knowledge/observed/candidates.json" --max-seconds 780
    step rep_load --mode lookups
    step rep_load --mode status
    ;;
  *)
    echo "unknown mode $mode" >&2; exit 2
    ;;
esac
log "done rc=$rc"
exit "$rc"
