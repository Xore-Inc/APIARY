#!/usr/bin/env bash
# payload-samples-store-sync.sh: incremental run of the encrypted sample store.
#
# Fetches the payload inventory and the YARA verdicts from the search index through the
# worker container (its Docker network alias; no published host port), then runs
# payload-samples-store.py. Runs as root (the Dionaea store is root-only). Refuses to run
# unless the USB store is mounted. Plaintext never touches disk: GPG reads each sample and
# writes only the encrypted file. See docs/PAYLOAD-EXPORT.md.
set -euo pipefail

ROOT=${PAYLOAD_STORE_ROOT:-/usr/local/libexec/apiary-payload-store}
MOUNT=${PAYLOAD_STORE_MOUNT:-/mnt/usb-recovery}
DEST=${PAYLOAD_STORE_DEST:-$MOUNT/apiary-payload-samples}
PASS=${PAYLOAD_STORE_PASSFILE:-/etc/apiary-payload-store-v2.pass}
EVIDENCE=${PAYLOAD_STORE_EVIDENCE:-/var/lib/apiary-payload-store/evidence}
# #3592: the worker is the swarm task of backend-workers_payload-inventory,
# which reaches Elasticsearch as elasticsearch:9200 on the apiary-es overlay.
# PAYLOAD_STORE_WORKER names a container instead (the Compose rollback copy
# hp-apiary-worker-payload-inventory, with PAYLOAD_STORE_ES set to :9243).
WORKER_SERVICE=${PAYLOAD_STORE_WORKER_SERVICE:-backend-workers_payload-inventory}
WORKER=${PAYLOAD_STORE_WORKER:-}
ES=${PAYLOAD_STORE_ES:-https://elasticsearch:9200}
# #3981: this timer's own ES user (root 0600 curl config, fed to curl on
# stdin with -K -, never on a command line) and, for an https ES, the CA as
# mounted inside the worker container.
CURLRC=${PAYLOAD_STORE_ES_CURLRC:-/etc/apiary/es-clients/apiary-payload-store.curlrc}
ES_CA=${PAYLOAD_STORE_ES_CA:-/etc/apiary/es-ca/ca.crt}

[[ $EUID -eq 0 ]] || {
  echo "run as root" >&2; exit 1
}
mountpoint -q "$MOUNT" || {
  echo "$MOUNT is not mounted; refusing to write" >&2; exit 1
}
[[ -s $PASS ]] || {
  echo "passphrase file $PASS missing or empty" >&2; exit 1
}

if [[ -z $WORKER ]]; then
  WORKER=$(docker ps -q --filter "label=com.docker.swarm.service.name=$WORKER_SERVICE" --filter status=running | head -n 1)
  [[ -n $WORKER ]] || {
    echo "no running task of $WORKER_SERVICE on this host" >&2; exit 1
  }
fi

WORK=$(mktemp -d /run/apiary-payload-store.XXXXXX)
trap 'rm -rf "$WORK"' EXIT
chmod 0700 "$WORK"
install -d -m 0700 "$EVIDENCE"

es_curl() {
  local tls=()
  [[ $ES != https:* ]] || tls=(--cacert "$ES_CA")
  if [[ -s $CURLRC ]]; then
    docker exec -i "$WORKER" curl -K - "${tls[@]}" "$@" <"$CURLRC"
  else
    docker exec "$WORKER" curl "${tls[@]}" "$@"
  fi
}

es_curl -sf -m 300 -H 'Content-Type: application/json' \
  "$ES/dashboard-payload-inventory-v1/_search?size=10000" \
  -d '{"size":10000,"track_total_hits":true,"query":{"match_all":{}},"_source":{"excludes":["Preview","AnalysisPath"]}}' \
  >"$WORK/inventory.json"

es_curl -sf -m 300 -H 'Content-Type: application/json' \
  "$ES/yara-analysis-v1/_search?size=10000" \
  -d '{"size":10000,"track_total_hits":true,"query":{"match_all":{}},"_source":["file.hash.sha256","yara.matches"]}' \
  >"$WORK/yara.json"

# Not `exec`: it would replace this shell and skip the EXIT trap, which left one
# work directory with both dumps in /run on every run (#4890).
nice -n 10 ionice -c3 /usr/bin/python3 -I "$ROOT/payload-samples-store.py" \
  --inventory "$WORK/inventory.json" \
  --yara "$WORK/yara.json" \
  --store "dionaea=/var/lib/docker/volumes/dionaea-lib/_data/binaries" \
  --store "cowrie=/opt/stacks/apiary/logs/cowrie/downloads" \
  --store "zeek-proxy-extract=/opt/stacks/apiary/logs/zeek-proxy-extract" \
  --store "uploaded=/var/lib/apiary-uploads/samples" \
  --store "sandbox-download=/var/lib/apiary-uploads/run-downloads" \
  --dest "$DEST" --mount "$MOUNT" --passphrase-file "$PASS" \
  --evidence "$EVIDENCE" --min-free-gb 20 \
  --work "$WORK" --es-worker "$WORKER" --es "$ES" --es-curlrc "$CURLRC" --es-ca "$ES_CA"
