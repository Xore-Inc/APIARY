#!/usr/bin/env bash
# Golden parity tests for sensor add-ons (#4112, docs/addons/EXAMPLE.md).
#
# For every addons/<name>/golden/ directory:
#   golden/logs/...          sample log lines laid out as Filebeat sees them under /logs
#                            (redacted live lines: documentation-range addresses,
#                            golden.example domains; scripts/tests/test_4112_addons.py
#                            enforces the redaction)
#   golden/filebeat.ndjson   what the real Filebeat makes of them
#   golden/expected.ndjson   the documents the real geoip-honeypot pipeline makes of those
#
# The test runs the same pinned Filebeat image the elk stack runs (read from its
# stack file), file output instead of Elasticsearch, then sends the events
# through _simulate on a throwaway Elasticsearch carrying the pipelines
# elasticsearch-setup.sh installs, and requires both stages to be byte-equal to the
# committed files. It does that twice:
#   1. with the repo's filebeat.yml as it is (the hand-written configuration on main:
#      the committed files are the current pipeline's output), and
#   2. with the cutover preview (`scripts/apiary addon render --out`: every pilot
#      adopted, its Filebeat entries moved into the generated regions).
# Both must produce the same bytes: that is the parity proof for the ingest half.
#
#   addons/tests/test_golden.sh                  compare (CI)
#   addons/tests/test_golden.sh --update         rewrite the committed files (from config 1)
#   addons/tests/test_golden.sh --filebeat-config PATH [NAME...]
#                                                 use another filebeat.yml for config 1
#
# Needs Docker and the two images. Without them it skips on a workstation and
# fails in CI (CI is set), where a skip would pass without comparing anything.
# Golden log files must be at least 1 KiB:
# filebeat.yml fingerprints files by their first KiB and ignores shorter ones.
set -euo pipefail

src_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
update=0
fb_config="$src_root/arcane/home/honeypot-elk/analysis/filebeat.yml"
names=()
while [ "$#" -gt 0 ]; do
  case "$1" in
    --update) update=1 ;;
    --filebeat-config)
      fb_config="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"; shift
      ;;
    -*)
      echo "unknown option $1" >&2; exit 2
      ;;
    *) names+=("$1") ;;
  esac
  shift
done

ES_IMAGE="docker.elastic.co/elasticsearch/elasticsearch:9.6.0@sha256:af6b869f3145a0f58406a780a6a212e50f54ab52f7eee94b402790d45858cb17"
# The stack runs the derived base image (#3923, base-images/filebeat-*) or, before
# that, the upstream one; either is the same Filebeat.
FB_IMAGE="$(grep -oE '(ghcr\.io/xore-inc/base-filebeat|docker\.elastic\.co/beats/filebeat):[^ "]*' \
  "$src_root/swarm/stacks/elk/stack.yml" | head -1 || true)"
[ -n "$FB_IMAGE" ] || {
  echo "FAIL: no filebeat image in swarm/stacks/elk/stack.yml" >&2; exit 1
}

cannot_run() {
  if [ -n "${CI:-}" ]; then
    echo "FAIL: $*; nothing was compared" >&2; exit 1
  fi
  echo "SKIP: $*"; exit 0
}
command -v docker >/dev/null 2>&1 || cannot_run "docker is not installed"
docker info >/dev/null 2>&1 || cannot_run "docker daemon is not reachable"
# Both images are pinned by digest, so a local copy is as good as a pull.
for img in "$ES_IMAGE" "$FB_IMAGE"; do
  docker image inspect "$img" >/dev/null 2>&1 ||
    "$src_root/scripts/ci-retry.sh" --attempts 3 -- docker pull -q "$img" >/dev/null ||
    cannot_run "could not pull $img"
done

container="es-addon-golden-$$"
tmp="$(mktemp -d)"
cleanup() {
  docker rm -f "$container" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT

# Reap survivors of a killed earlier run (same convention as test_geoip_pipeline.sh).
for stale_id in $(docker ps -aq --filter "name=^/es-addon-golden-" 2>/dev/null); do
  stale_created="$(docker inspect -f '{{.Created}}' "$stale_id" 2>/dev/null)" || continue
  stale_epoch="$(date -u -d "$stale_created" +%s 2>/dev/null)" || continue
  [ "$(($(date -u +%s) - stale_epoch))" -ge 3600 ] || continue
  docker rm -fv "$stale_id" >/dev/null 2>&1 || true
done

fail() {
  echo "FAIL: $*" >&2; exit 1
}
pass() { echo "ok - $*"; }

# GeoIP downloads off: the pipeline's geoip processors then find no database and
# add nothing, the same on every run (golden addresses are documentation ranges anyway).
docker run -d --name "$container" -p "127.0.0.1::9200" \
  -e discovery.type=single-node -e xpack.security.enabled=false \
  -e cluster.routing.allocation.disk.threshold_enabled=false \
  -e ingest.geoip.downloader.enabled=false \
  -e ES_JAVA_OPTS="-Xms512m -Xmx512m" \
  "$ES_IMAGE" >/dev/null
port="$(docker port "$container" 9200/tcp | head -n1 | sed 's/.*://')"
es_url="http://127.0.0.1:${port}"
ready=0
for _ in $(seq 1 40); do
  if curl -fsS "$es_url/_cluster/health?wait_for_status=yellow&timeout=3s" >/dev/null 2>&1; then
    ready=1; break
  fi
  sleep 3
done
[ "$ready" -eq 1 ] || fail "Elasticsearch did not reach yellow at $es_url"

# The three pipelines elasticsearch-setup.sh installs for honeypot-v2 documents,
# extracted from their heredocs so this never carries a copy. The two sub-pipelines
# use enrich policies a throwaway cluster does not have; geoip-honeypot calls them
# with ignore_failure, so whether they install changes nothing, but it is reported.
setup="$src_root/arcane/home/honeypot-init/analysis/elasticsearch-setup.sh"
extract() {
  local var="$1" out="$2" start body_start end_rel
  start=$(grep -n "^${var}=\"\$(cat <<'JSON'" "$setup" | head -1 | cut -d: -f1)
  [ -n "$start" ] || fail "no ${var} heredoc in elasticsearch-setup.sh"
  body_start=$((start + 1))
  end_rel=$(tail -n "+$body_start" "$setup" | grep -n '^JSON$' | head -1 | cut -d: -f1)
  sed -n "${body_start},$((body_start + end_rel - 2))p" "$setup" |
    sed 's#__ES_HOME_NET_JSON__#["192.0.2.1"]#; s#__ES_PUBLIC_IP__#192.0.2.2#' >"$out"
  python3 -c "import json,sys; json.load(open(sys.argv[1]))" "$out" || fail "$var body is not JSON"
}
for pair in threat_pipeline_body:apiary-threat-enrich reputation_pipeline_body:apiary-reputation-enrich geoip_pipeline_body:geoip-honeypot; do
  var="${pair%%:*}"
  name="${pair#*:}"
  extract "$var" "$tmp/$name.json"
  if curl -fsS -X PUT "$es_url/_ingest/pipeline/$name" -H 'Content-Type: application/json' \
    --data-binary "@$tmp/$name.json" >/dev/null 2>&1; then
    echo "# pipeline $name installed"
  else
    [ "$name" = "geoip-honeypot" ] && fail "Elasticsearch rejected geoip-honeypot"
    echo "# pipeline $name not installable on a bare cluster (called with ignore_failure)"
  fi
done

if [ "${#names[@]}" -eq 0 ]; then
  for d in "$src_root"/addons/*/golden; do [ -d "$d/logs" ] && names+=("$(basename "$(dirname "$d")")"); done
fi
[ "${#names[@]}" -gt 0 ] || fail "no addons/*/golden/logs found"

# Filebeat writes as the account that runs this test. In a rootless engine that
# account is the container's root.
fb_user="$(id -u)"
case "$(docker info --format '{{.SecurityOptions}}' 2>/dev/null)" in
  *name=rootless*) fb_user=0 ;;
esac

# One Filebeat + _simulate pass for one add-on with one config; leaves
# $work/filebeat.ndjson and $work/expected.ndjson.
run_pass() {
  local name="$1" config="$2" work="$3" g="$src_root/addons/$1/golden"
  rm -rf "$work"
  mkdir -p "$work/out" "$work/data"
  cp -r "$g/logs" "$work/logs"
  chmod -R a+rX "$work/logs"
  chmod 777 "$work/out" "$work/data"
  while IFS= read -r -d '' f; do
    [ "$(stat -c %s "$f")" -ge 1024 ] || fail "addons/$name: ${f#"$work/"} is under 1 KiB (Filebeat would ignore it)"
  done < <(find "$work/logs" -type f -print0)
  docker run --rm --user "$fb_user" \
    -v "$work/logs:/logs:ro" -v "$config:/usr/share/filebeat/filebeat.yml:ro" \
    -v "$work/out:/out" -v "$work/data:/fbdata" \
    "$FB_IMAGE" filebeat --once -e --strict.perms=false -E path.data=/fbdata \
    -E output.elasticsearch.enabled=false -E output.file.enabled=true -E output.file.path=/out \
    -E output.file.filename=events -E logging.level=error >"$work/filebeat.log" 2>&1 ||
    {
      cat "$work/filebeat.log" >&2
      fail "filebeat failed for $name"
    }
  local events
  events=$(find "$work/out" -name 'events*' -type f | sort)
  [ -n "$events" ] || {
    cat "$work/filebeat.log" >&2
    fail "filebeat wrote no events for $name"
  }
  # shellcheck disable=SC2086 # one path per line, no spaces (mktemp)
  cat $events >"$work/events.ndjson"
  python3 "$src_root/addons/tests/golden.py" filebeat "$config" "$work/events.ndjson" >"$work/filebeat.ndjson"
  python3 "$src_root/addons/tests/golden.py" simulate-body "$work/filebeat.ndjson" >"$work/body.json"
  curl -fsS -X POST "$es_url/_ingest/pipeline/geoip-honeypot/_simulate" -H 'Content-Type: application/json' \
    --data-binary "@$work/body.json" >"$work/response.json" || fail "_simulate failed for $name"
  python3 "$src_root/addons/tests/golden.py" documents "$work/response.json" >"$work/expected.ndjson"
}

# Config 2: the cutover preview. Pilots whose Filebeat entries do not move (read
# from the enriched glob) leave filebeat.yml unchanged, so it is the repo file then.
python3 "$src_root/scripts/apiary_addon.py" --root "$src_root" render --out "$tmp/cutover" >/dev/null ||
  fail "scripts/apiary addon render --out failed"
cutover_config="$tmp/cutover/arcane/home/honeypot-elk/analysis/filebeat.yml"
[ -f "$cutover_config" ] || cutover_config="$fb_config"

status=0
for name in "${names[@]}"; do
  g="$src_root/addons/$name/golden"
  [ -d "$g/logs" ] || fail "addons/$name/golden/logs missing"
  run_pass "$name" "$fb_config" "$tmp/$name/current"
  work="$tmp/$name/current"
  in_lines=$(cat "$work"/logs/*/* | grep -c . || true)
  out_lines=$(grep -c . "$work/filebeat.ndjson" || true)
  [ "$in_lines" = "$out_lines" ] || {
    echo "FAIL: $name: $in_lines input lines, $out_lines events" >&2
    status=1
  }

  for stage in filebeat expected; do
    if [ "$update" -eq 1 ]; then
      cp "$work/$stage.ndjson" "$g/$stage.ndjson"
      echo "updated addons/$name/golden/$stage.ndjson"
    elif [ ! -f "$g/$stage.ndjson" ]; then
      echo "FAIL: addons/$name/golden/$stage.ndjson missing (record it with --update)" >&2
      status=1
    elif cmp -s "$work/$stage.ndjson" "$g/$stage.ndjson"; then
      pass "$name $stage stage byte-equal, current config ($out_lines documents)"
    else
      echo "FAIL: $name $stage stage differs from addons/$name/golden/$stage.ndjson:" >&2
      diff -u "$g/$stage.ndjson" "$work/$stage.ndjson" >&2 || true
      status=1
    fi
  done

  run_pass "$name" "$cutover_config" "$tmp/$name/cutover"
  for stage in filebeat expected; do
    if cmp -s "$tmp/$name/cutover/$stage.ndjson" "$g/$stage.ndjson"; then
      pass "$name $stage stage byte-equal, cutover config"
    else
      echo "FAIL: $name $stage stage with the cutover config differs from the current one:" >&2
      diff -u "$g/$stage.ndjson" "$tmp/$name/cutover/$stage.ndjson" >&2 || true
      status=1
    fi
  done
done
exit "$status"
