#!/usr/bin/env bash
# Installed root:root 0755 at /opt/github-ci-runner-helpers/ by
# install-deploy-runner.sh and run via its NOPASSWD sudoers grant (#4321).
#
# The doc-count watch (.github/workflows/es-doc-count-watch.yml) compares the
# telemetry indices' document counts with the last run. Elasticsearch is
# secured (#3981): the watch's own user `apiary-doc-count-watch` (monitor and
# view_index_metadata on the telemetry families, read_ilm; it cannot read a
# document) sits in a root 0600 curl config the runner cannot read. This
# helper runs the collect step as root in a throwaway container on the
# apiary-es overlay (the elasticsearch stack's network) and prints only the JSON report, so the credential never
# reaches the runner's environment, argv or logs. The script it runs is the
# root-owned copy installed next to this file, not the runner's checkout. It
# takes no arguments on purpose.
set -euo pipefail

helpers=/opt/github-ci-runner-helpers
curlrc=/etc/apiary/es-clients/apiary-doc-count-watch.curlrc
state=/var/lib/apiary-doc-count-watch
if [ ! -f "$curlrc" ]; then
  echo '{"error": "no '"$curlrc"': run scripts/es-security-provision.py (docs/elasticsearch-security.md)"}'
  exit 2
fi
install -d -m 0700 -o root -g root "$state"
# Same pinned image as sensor-freshness-watch.service: apiary-es is internal,
# so nothing can be fetched at run time.
exec docker run --rm --network apiary-es \
  --mount "type=bind,source=$helpers/es-doc-count-watch.py,target=/w/watch.py,readonly" \
  --mount "type=bind,source=$helpers/watch_outcome.py,target=/w/watch_outcome.py,readonly" \
  --mount "type=bind,source=$curlrc,target=/run/es.curlrc,readonly" \
  --mount "type=bind,source=/etc/apiary/es-ca.crt,target=/run/es-ca.crt,readonly" \
  --mount "type=bind,source=$state,target=/state" \
  -e ELASTICSEARCH_URL=https://elasticsearch:9200 \
  -e ES_CURL_CONFIG=/run/es.curlrc \
  -e ES_CA_CERT=/run/es-ca.crt \
  ghcr.io/xore-inc/base-python:3.15-alpine@sha256:77a06633038b2dcf630304fadedb32e9bfa1ddb6bacc8f9adb11695088621913 \
  python3 -I /w/watch.py collect --state-dir /state
