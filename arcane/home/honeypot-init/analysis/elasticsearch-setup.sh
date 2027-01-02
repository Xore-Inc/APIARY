#!/bin/sh
set -eu

es_url="${ELASTICSEARCH_URL:-http://elasticsearch:9200}"

# #3981: this one-shot's own ES user (apiary-es-setup) and the APIARY CA, as
# a curl config file that every curl below reads ($CURL_HOME/.curlrc), so no
# password is ever in a command line. Unset = anonymous (pre-security).
if [ -n "${ES_USERNAME:-}" ] || [ -n "${ES_CA_CERT:-}" ]; then
  CURL_HOME=$(mktemp -d)
  export CURL_HOME
  (
    umask 077
    [ -z "${ES_USERNAME:-}" ] || printf 'user = "%s:%s"\n' "$ES_USERNAME" "${ES_PASSWORD:?ES_PASSWORD is required with ES_USERNAME}"
    [ -z "${ES_CA_CERT:-}" ] || printf 'cacert = "%s"\n' "$ES_CA_CERT"
  ) >"$CURL_HOME/.curlrc"
fi

until curl -fsS "$es_url/_cluster/health" >/dev/null; do
  sleep 2
done

curl -fsS -X PUT "$es_url/_snapshot/honeypot-fs" \
  -H 'Content-Type: application/json' \
  --data-binary '{"type":"fs","settings":{"location":"/snapshots","compress":true}}' >/dev/null

# #3904: the daily snapshot. indices "*" with expand_wildcards "all" is what
# includes the honeypot-v2-* data streams and their .ds-* backing indices; the
# old "*,-.*" pattern silently dropped every one of them, because the dot
# exclusion also matched the backing indices. Do not add a "-.*" exclusion
# here. ignore_unavailable keeps a transient system index from failing the
# whole run. Retention keeps 14 days, never fewer than 3 snapshots.
curl -fsS -X PUT "$es_url/_slm/policy/honeypot-daily" \
  -H 'Content-Type: application/json' \
  --data-binary @- >/dev/null <<'JSON'
{
  "schedule": "0 30 3 * * ?",
  "name": "<honeypot-daily-{now/d}>",
  "repository": "honeypot-fs",
  "config": {
    "indices": ["*"],
    "expand_wildcards": "all",
    "include_global_state": true,
    "feature_states": ["kibana"],
    "ignore_unavailable": true
  },
  "retention": {
    "expire_after": "14d",
    "min_count": 3,
    "max_count": 14
  }
}
JSON

# #3283: the per-node shard ceiling stays at Elasticsearch's 1000 default, and
# is deliberately NOT pinned here. The 1000 default is what stopped every new
# index being created on 2026-09-21, dead-lettering all sensor ingest -- but the
# fix is that every shard family is bounded, not that the ceiling moves. Raising
# it in the repo hides the next unbounded family instead of failing it.
#
# tests/docs/test_3283_shard_budget.py projects the real steady state from the
# filebeat routing rules and the ILM min_ages (467 shards at 21d, 656 at 30d)
# and fails if that projection ever approaches 1000. If a future run ever needs
# more than 1000, the answer is a shorter retention window and fewer index
# families, not a larger ceiling. test_3283_fix.py asserts this file does not
# pin the ceiling, so the two tests cannot drift apart again.
# Bounded retention prevents a noisy internet-wide scan or IDS signature from
# filling the homeserver disk. Daily Filebeat names already provide rollover
# for suricata/portbridge/dead-letter/analysis-results (a fresh, plain
# date-named index each day -- see analysis/filebeat.yml's output.elasticsearch
# indices routing); ILM only has to delete the old ones once they age out.
# honeypot-30d is deliberately NOT in this loop -- see the #585 block below
# for why it needs a real rollover action instead of this delete-only shape.
#
# #261: every retention window in this stack (these ILM policies, the
# on-disk JSON retention in log-maintenance.sh/suricata-log-maintenance.sh/
# portbridge-log-maintenance.sh, and BISTREAMS_RETENTION_DAYS in
# dedupe-payloads.py) derives its default from this one operator-facing
# knob, T-Pot-style, instead of each hardcoding its own number. Ratios below
# match this stack's previous independent defaults (7d/30d, 60d/30d,
# 180d/30d) so a plain default deploy behaves exactly as before; an operator
# who sets HONEYPOT_RETENTION_DAYS scales every window at once.
#
# Policy *names* stay fixed (suricata-7d etc.) even though the actual
# min_age they enforce is now dynamic -- they are stable ILM policy
# identifiers referenced by index templates elsewhere in this file, not a
# literal claim about the configured duration. That holds for all the
# policies below, including honeypot-30d (#2193: its name predates the
# knob and other tooling references it by name only).
#
# suricata-60d (#4336) is for the Suricata types with one index a month.
# suricata-7d is the name that misleads most: since #4321 it enforces the FULL
# retention window (21d at HONEYPOT_RETENTION_DAYS=21), not 7/30 of it. It keeps
# its name instead of becoming suricata-21d because a policy's name is its
# identity: renaming means a new policy, the suricata-events template and every
# existing suricata-* index re-pointed, and the old policy deleted by hand --
# all to print a number the knob can change again tomorrow.
retention_days="${HONEYPOT_RETENTION_DAYS:-30}"
# #3283: zeek and zeek-proxy write one index per log type per MONTH
# (filebeat.yml), so their delete age is twice the retention window: a month's
# index is created on its first day, and deleting it at 30 days would drop the
# last weeks of that month early. zeek-60d / zeek-proxy-60d keep every record
# 30-60 days. zeek-30d / zeek-proxy-30d stay defined for the daily indices
# created before the switch (their lifecycle name is fixed at creation), so
# those still expire on the old schedule.
# #4321: Suricata keeps the same window as the honeypot events it explains. The
# old retention*7/30 share (4d at 21) deleted a Suricata day four days after it
# was written while the matching honeypot-v2 events stayed 21 days, so an alert
# could not be followed back to its flow, DNS or TLS records.
# #4336: traefik-30d, dashboard-app-30d and suricata-60d cover monthly indices
# too, so they get the doubled age as well.
for spec in "suricata-7d:${retention_days}d" "suricata-60d:$((retention_days * 2))d" \
  "dead-letter-60d:$((retention_days * 2))d" "portbridge-30d:${retention_days}d" \
  "dionaea-incidents-30d:${retention_days}d" \
  "traefik-30d:$((retention_days * 2))d" \
  "zeek-30d:${retention_days}d" "zeek-proxy-30d:${retention_days}d" "huginn-30d:${retention_days}d" \
  "zeek-60d:$((retention_days * 2))d" "zeek-proxy-60d:$((retention_days * 2))d" \
  "extracted-files-30d:${retention_days}d" \
  "dashboard-app-30d:$((retention_days * 2))d" \
  "analysis-results-180d:$((retention_days * 6))d" \
  "canary-selftest-60d:$((retention_days * 2))d"; do
  name=${spec%%:*}
  age=${spec#*:}
  curl -fsS -X PUT "$es_url/_ilm/policy/$name" \
    -H 'Content-Type: application/json' \
    --data-binary "{\"policy\":{\"phases\":{\"hot\":{\"actions\":{}},\"delete\":{\"min_age\":\"$age\",\"actions\":{\"delete\":{}}}}}}" >/dev/null
done

# #585: honeypot-30d is the one policy attached to a real ILM-managed data
# stream (honeypot-events-v2's own template below, "data_stream": {}) rather
# than a plain Filebeat date-named index -- confirmed live against a real
# Elasticsearch instance that without an explicit rollover action in the hot
# phase, ILM will not (structurally cannot) delete a data stream's write
# index, since a write index can only be removed after it has rolled over.
# With hot.actions empty (this policy's shape before this fix), the delete
# phase gets permanently stuck at "wait-for-shard-history-leases" and the
# single backing index grows unbounded forever -- the 30-day retention this
# policy is supposed to enforce did nothing at all. Daily rollover matches
# suricata-7d/portbridge-30d's own per-day cadence above (they get a new
# index each day from Filebeat's date-named pattern instead); 25gb is a
# secondary safety trigger so an unusually heavy single day still rolls
# rather than growing one shard past a healthy size.
# #2193: delete.min_age derives from retention_days like every other
# policy above -- this was the one ILM policy still hardcoding "30d",
# so an operator who shrank HONEYPOT_RETENTION_DAYS to reclaim disk saw
# every secondary family shrink while the dominant raw-events stream
# ignored the knob entirely. Body is assembled with escaped double quotes
# (same idiom as the loop) precisely because a single-quoted literal is
# what silently prevented ${retention_days} from ever expanding here.
# The #585 rollover mechanics and 25gb safety trigger are unchanged.
curl -fsS -X PUT "$es_url/_ilm/policy/honeypot-30d" \
  -H 'Content-Type: application/json' \
  --data-binary "{\"policy\":{\"phases\":{\"hot\":{\"actions\":{\"rollover\":{\"max_age\":\"1d\",\"max_primary_shard_size\":\"25gb\"}}},\"delete\":{\"min_age\":\"${retention_days}d\",\"actions\":{\"delete\":{}}}}}}" >/dev/null

# #827: this stack's own address(es), so the Suricata block below can tell
# "the honeypot itself" apart from the actual remote party -- same real
# value(s) as vps/.env's SURICATA_HOME_NET and ml-worker/.env's ML_HOME_NET
# (each entered separately since this runs on a different host than
# either). NOT the same CIDR-list convention those two use, deliberately:
# bare comma-separated IPs, exact string match, no /32 or subnet syntax --
# the Painless script below checks List.contains(), and Painless has no
# convenient CIDR-containment primitive the way Python's ipaddress module
# does. Exact match is enough here: this stack's real home-net is always
# one or two fixed host addresses, never a range. Empty by default --
# unset means the swap below never triggers, which is the pre-#827
# behaviour (source/destination trusted positionally), still correct for
# every event type except Suricata netflow (see the pipeline comment).
#
# Builds a JSON array literal for the ingest script's "params" field --
# this whole pipeline body is a single-quoted heredoc (no shell expansion),
# so this is assembled separately and substituted in below rather than
# interpolated inline, keeping the giant Painless string free of shell
# quoting hazards.
# #1765: the VPS's own public address. Traefik logs the client side of a
# connection but never the address it accepted on, so the wire tuple needs
# this supplied. Set unconditionally -- it was originally assigned inside the
# ES_HOME_NET branch below, which left it unbound (and fatal under set -u)
# whenever ES_HOME_NET was not set. Empty is safe: the painless guard skips
# the whole wire block, so Traefik records carry no wire join key rather than
# a wrong one.
es_public_ip="${PUBLIC_IP:-}"

es_home_net_json="[]"
if [ -n "${ES_HOME_NET:-}" ]; then
  es_home_net_json=$(printf '%s' "$ES_HOME_NET" | tr ',' '\n' | sed 's/^ *//; s/ *$//' | grep -v '^$' | sed 's/.*/"&"/' | paste -sd, -)
  es_home_net_json="[$es_home_net_json]"
fi

# #3478: the addresses the decoy check sends from, comma separated. Their events
# on a decoy port (sensor-side and network) go to decoy-check-v1-* instead of
# their usual index, so no statistic, alert, model or export reads them: the same
# way canary self-tests have a family of their own (#4522). Traffic of these
# addresses to any other port stays where it is. Empty moves nothing.
es_probe_ips=$(printf '%s' "${APIARY_PROBE_IPS:-}" | tr -cd '0-9a-fA-F.:,')

# Never downgrade a configured pipeline. Run by hand (outside the Compose
# service, which passes ES_HOME_NET and PUBLIC_IP from honeypot-init's .env),
# this script used to install geoip-honeypot with home_net=[] and
# public_ip="": from 2026-11-30 23:51Z to 2026-12-01 10:07Z the deployment's
# own public addresses were not treated as fleet, the Suricata/HG direction
# swap was off, and Traefik records lost their wire_* tuple. If a value is
# empty here but set in the live pipeline, stop before anything below is
# written. ES_SETUP_ALLOW_EMPTY_HOME_NET=1 overrides, for a deliberate removal.
if [ "${ES_SETUP_ALLOW_EMPTY_HOME_NET:-0}" != 1 ]; then
  live_geoip=$(curl -fsS "$es_url/_ingest/pipeline/geoip-honeypot" 2>/dev/null || true)
  if [ -z "${ES_HOME_NET:-}" ] && printf '%s' "$live_geoip" | grep -q '"home_net":\["'; then
    echo "elasticsearch-setup: ES_HOME_NET is empty but the live geoip-honeypot pipeline has home_net set;" \
      "refusing to clear it. Run through the honeypot-init Compose service (its .env carries the value)," \
      "export ES_HOME_NET, or set ES_SETUP_ALLOW_EMPTY_HOME_NET=1." >&2
    exit 1
  fi
  if [ -z "$es_public_ip" ] && printf '%s' "$live_geoip" | grep -q '"public_ip":"[^"]'; then
    echo "elasticsearch-setup: PUBLIC_IP is empty but the live geoip-honeypot pipeline has public_ip set;" \
      "refusing to clear it. Run through the honeypot-init Compose service, export PUBLIC_IP," \
      "or set ES_SETUP_ALLOW_EMPTY_HOME_NET=1." >&2
    exit 1
  fi
  # With private addresses only, our own public ones would be counted and located
  # as visitors.
  if [ -n "${ES_HOME_NET:-}" ] && [ -z "$es_public_ip" ] && ! printf '%s\n' "$ES_HOME_NET" | tr ', ' '\n\n' | grep -v '^$' |
    grep -qvE '^(10|127|192\.168|169\.254|172\.(1[6-9]|2[0-9]|3[01]))\.|^(::1|[fF][cCdD]|[fF][eE][89abAB])'; then
    echo "elasticsearch-setup: ES_HOME_NET holds private addresses only and PUBLIC_IP is empty: name this" \
      "deployment's public addresses, or set ES_SETUP_ALLOW_EMPTY_HOME_NET=1 if it has none." >&2
    exit 1
  fi
  if [ -z "$es_probe_ips" ] && printf '%s' "$live_geoip" | grep -q '"probe_ips":"[0-9a-fA-F]'; then
    echo "elasticsearch-setup: APIARY_PROBE_IPS is empty but the live geoip-honeypot pipeline has probe_ips set;" \
      "refusing to clear it. Run through the honeypot-init Compose service, export APIARY_PROBE_IPS," \
      "or set ES_SETUP_ALLOW_EMPTY_HOME_NET=1." >&2
    exit 1
  fi
fi

# Geo enrichment is best-effort. Listener/startup events legitimately contain
# an empty source IP and must still be indexed rather than rejected.
#
# #1240: the script below only maps honeypot.shasum -> file.hash.sha256 for
# cowrie.session.file_download/file_upload, not unconditionally for every
# honeypot.shasum present. Confirmed live: cowrie.log.closed (a TTY session
# recording closing, no payload involved) also carries a honeypot.shasum
# field -- populated with the ttylog recording's own filename-derived
# session ID, not a captured file's hash -- and an unconditional mapping
# tagged 51k+ documents with a bogus file.hash.sha256 (vs. 2.9k genuine
# file_download hashes), corrupting every payload-hash-keyed feature that
# reads it (attacker-identity entity panels, correlation, dedup) with
# stale/wrong hash references that 404 when clicked.
# #4075/#4076/#4339: correlation and threat-knowledge plumbing, set up before
# geoip-honeypot because its last processors use all of it.
#
# 1. Knowledge indices, filled by scripts/upstream-knowledge-sync.py `load`
#    from the official upstream lists (MITRE attack-stix-data, the CVE
#    Program's cvelistV5, CISA KEV, NVD CVSS), one row per id, each row
#    carrying the upstream version it came from. Created empty here so the
#    enrich policies below have a source with the match field mapped; the
#    sync fills them and re-executes the policies. apiary-knowledge-meta-v1
#    holds one manifest per source (version, release, retrieval time, URLs,
#    SHA-256 per file, licence), which is what makes freshness traceable.
for knowledge_index in apiary-knowledge-attack-v1 apiary-knowledge-cve-v1 apiary-knowledge-meta-v1; do
  if ! curl -fs -o /dev/null "$es_url/$knowledge_index"; then
    case "$knowledge_index" in
      apiary-knowledge-attack-v1)
        knowledge_mapping='{"dynamic": false, "properties": {"kind": {"type": "keyword"}, "id": {"type": "keyword"}, "name": {"type": "keyword"}, "own_name": {"type": "keyword"}, "shortname": {"type": "keyword"}, "domain": {"type": "keyword"}, "order": {"type": "integer"}, "parent": {"type": "keyword"}, "subtechnique": {"type": "boolean"}, "tactic_ids": {"type": "keyword"}, "tactic_names": {"type": "keyword"}, "revoked": {"type": "boolean"}, "deprecated": {"type": "boolean"}, "current": {"type": "boolean"}, "url": {"type": "keyword"}, "attack_version": {"type": "keyword"}}}'
        ;;
      apiary-knowledge-cve-v1)
        knowledge_mapping='{"dynamic": false, "properties": {"id": {"type": "keyword"}, "state": {"type": "keyword"}, "valid": {"type": "boolean"}, "published": {"type": "keyword"}, "updated": {"type": "keyword"}, "title": {"type": "text"}, "description": {"type": "text"}, "kev": {"type": "boolean"}, "kev_date_added": {"type": "keyword"}, "kev_due_date": {"type": "keyword"}, "kev_ransomware": {"type": "boolean"}, "kev_name": {"type": "keyword"}, "kev_vendor": {"type": "keyword"}, "kev_product": {"type": "keyword"}, "cvss_version": {"type": "keyword"}, "cvss_score": {"type": "float"}, "cvss_severity": {"type": "keyword"}, "cvss_vector": {"type": "keyword"}, "cvss_source": {"type": "keyword"}, "cvelist_version": {"type": "keyword"}, "kev_version": {"type": "keyword"}, "nvd_version": {"type": "keyword"}}}'
        ;;
      *)
        knowledge_mapping='{"dynamic": false, "properties": {"source": {"type": "keyword"}, "upstream": {"type": "keyword"}, "version": {"type": "keyword"}, "upstream_release": {"type": "keyword"}, "retrieved_at": {"type": "date"}, "loaded_at": {"type": "date"}, "loaded_rows": {"type": "long"}}}'
        ;;
    esac
    curl -fsS -X PUT "$es_url/$knowledge_index" -H 'Content-Type: application/json' \
      --data-binary "{\"settings\": {\"number_of_shards\": 1, \"number_of_replicas\": 0}, \"mappings\": $knowledge_mapping}" >/dev/null
  fi
done
# #4339: fields added after the indices first existed. A mapping update only
# adds properties (dynamic: false keeps everything else unindexed), so this is
# safe to repeat on every run and on an index that already has them.
curl -fsS -X PUT "$es_url/apiary-knowledge-cve-v1/_mapping" -H 'Content-Type: application/json' \
  --data-binary '{"properties": {"epss_score": {"type": "float"}, "epss_percentile": {"type": "float"}, "epss_version": {"type": "keyword"}}}' >/dev/null
curl -fsS -X PUT "$es_url/apiary-knowledge-meta-v1/_mapping" -H 'Content-Type: application/json' \
  --data-binary '{"properties": {"kind": {"type": "keyword"}, "status": {"type": "keyword"}, "synced_at": {"type": "date"}, "last_attempt_at": {"type": "date"}, "last_error": {"type": "keyword", "ignore_above": 1024}, "schedule": {"type": "keyword"}, "stale_after_hours": {"type": "integer"}, "upstream_published_at": {"type": "keyword"}}}' >/dev/null
# 1b. #4339 IOC sources (abuse.ch URLhaus / ThreatFox / MalwareBazaar), one
# row per source and indicator, and the detections the scheduled Sigma run
# stores (one document per rule and matching event; the event stays where it is).
if ! curl -fs -o /dev/null "$es_url/apiary-knowledge-ioc-v1"; then
  curl -fsS -X PUT "$es_url/apiary-knowledge-ioc-v1" -H 'Content-Type: application/json' \
    --data-binary '{"settings": {"number_of_shards": 1, "number_of_replicas": 0}, "mappings": {"dynamic": false, "properties": {"type": {"type": "keyword"}, "value": {"type": "keyword", "ignore_above": 2048}, "source": {"type": "keyword"}, "ioc_version": {"type": "keyword"}, "threat": {"type": "keyword"}, "malware": {"type": "keyword"}, "tags": {"type": "keyword"}, "first_seen": {"type": "keyword"}, "last_seen": {"type": "keyword"}, "confidence": {"type": "integer"}, "status": {"type": "keyword"}, "reference": {"type": "keyword", "ignore_above": 1024}}}}' >/dev/null
fi
# #4339 feeds-2: the typed keys the reputation enrich policies match on
# (network = ip_range for the range policy, sha256 / domain / ja3 / cert_sha1),
# the per-row verdict and the MISP / OTX "pulse" a row came from. Safe to repeat.
curl -fsS -X PUT "$es_url/apiary-knowledge-ioc-v1/_mapping" -H 'Content-Type: application/json' \
  --data-binary '{"properties": {"network": {"type": "ip_range"}, "sha256": {"type": "keyword"}, "domain": {"type": "keyword"}, "ja3": {"type": "keyword"}, "cert_sha1": {"type": "keyword"}, "verdict": {"type": "keyword"}, "pulse_id": {"type": "keyword"}, "pulse_name": {"type": "keyword", "ignore_above": 512}, "pulse_author": {"type": "keyword"}, "pulse_url": {"type": "keyword", "ignore_above": 1024}}}' >/dev/null
# #4706: whether the list takes an entry off when it is no longer true.
curl -fsS -X PUT "$es_url/apiary-knowledge-ioc-v1/_mapping" -H 'Content-Type: application/json' \
  --data-binary '{"properties": {"maintained": {"type": "boolean"}}}' >/dev/null
# #4706: what such a list took off, for 90 days and for the reputation page
# only: no enrich policy reads it, so nothing here marks an event.
if ! curl -fs -o /dev/null "$es_url/apiary-knowledge-ioc-ended-v1"; then
  curl -fsS -X PUT "$es_url/apiary-knowledge-ioc-ended-v1" -H 'Content-Type: application/json' \
    --data-binary '{"settings": {"number_of_shards": 1, "number_of_replicas": 0}, "mappings": {"dynamic": false, "properties": {"source": {"type": "keyword"}, "type": {"type": "keyword"}, "value": {"type": "keyword", "ignore_above": 2048}, "network": {"type": "ip_range"}, "sha256": {"type": "keyword"}, "domain": {"type": "keyword"}, "verdict": {"type": "keyword"}, "ended_at": {"type": "date"}, "ended_in": {"type": "keyword"}}}}' >/dev/null
fi
# Lookup-service results (AbuseIPDB, GreyNoise, CrowdSec, VirusTotal, Hybrid
# Analysis, URLScan, OTX, Pulsedive, Shodan InternetDB, MalShare), one row per
# source and indicator, written by upstream-reputation-feeds.py load.
if ! curl -fs -o /dev/null "$es_url/apiary-knowledge-reputation-v1"; then
  curl -fsS -X PUT "$es_url/apiary-knowledge-reputation-v1" -H 'Content-Type: application/json' \
    --data-binary '{"settings": {"number_of_shards": 1, "number_of_replicas": 0}, "mappings": {"dynamic": false, "properties": {"source": {"type": "keyword"}, "indicator": {"type": "keyword"}, "indicator_type": {"type": "keyword"}, "found": {"type": "boolean"}, "verdict": {"type": "keyword"}, "score": {"type": "float"}, "summary": {"type": "keyword", "ignore_above": 512}, "tags": {"type": "keyword"}, "malware": {"type": "keyword"}, "pulse_ids": {"type": "keyword"}, "pulse_names": {"type": "keyword", "ignore_above": 512}, "ports": {"type": "integer"}, "cves": {"type": "keyword"}, "reference": {"type": "keyword", "ignore_above": 1024}, "source_version": {"type": "keyword"}, "looked_up_at": {"type": "date"}, "expires_at": {"type": "date"}, "details": {"type": "object", "enabled": false}, "pulses": {"type": "object", "enabled": false}}}}' >/dev/null
fi
if ! curl -fs -o /dev/null "$es_url/apiary-detections-v1"; then
  curl -fsS -X PUT "$es_url/apiary-detections-v1" -H 'Content-Type: application/json' \
    --data-binary '{"settings": {"number_of_shards": 1, "number_of_replicas": 0}, "mappings": {"dynamic": false, "properties": {"@timestamp": {"type": "date"}, "detected_at": {"type": "date"}, "detection": {"properties": {"engine": {"type": "keyword"}, "target": {"type": "keyword"}, "release": {"type": "keyword"}, "query": {"type": "keyword", "index": false}, "withdrawn_at": {"type": "date"}, "withdrawn_reason": {"type": "keyword"}}}, "rule": {"properties": {"id": {"type": "keyword"}, "title": {"type": "keyword"}, "level": {"type": "keyword"}, "status": {"type": "keyword"}, "author": {"type": "keyword"}, "description": {"type": "text"}, "references": {"type": "keyword", "index": false}, "tags": {"type": "keyword"}, "attack": {"type": "keyword"}, "license": {"type": "keyword"}, "source": {"type": "keyword"}, "package": {"type": "keyword"}, "release": {"type": "keyword"}}}, "event": {"properties": {"index": {"type": "keyword"}, "id": {"type": "keyword"}, "sensor": {"type": "keyword"}, "category": {"type": "keyword"}}}, "session": {"properties": {"id": {"type": "keyword"}}}, "source": {"properties": {"ip": {"type": "ip", "ignore_malformed": true}}}, "destination": {"properties": {"port": {"type": "integer", "ignore_malformed": true}}}, "network": {"properties": {"community_id": {"type": "keyword"}}}, "threat": {"properties": {"technique": {"properties": {"id": {"type": "keyword"}}}}}, "excerpt": {"type": "flattened", "ignore_above": 4096}}}}' >/dev/null
fi
# #5217: the backend answers viewers only when it can read the list of decoy
# tokens, so a new store starts with an empty one. Only a store without events:
# where events exist, a missing list is a fault to look at, not to paper over.
if ! curl -fs -o /dev/null "$es_url/dashboard-canarytokens-v1"; then
  event_indices=$(curl -fsS "$es_url/_cat/indices/honeypot-v*,traefik-v*,zeek-*,suricata-v*?h=index&expand_wildcards=all")
  if [ -z "$event_indices" ]; then
    curl -fsS -X PUT "$es_url/dashboard-canarytokens-v1" -H 'Content-Type: application/json' \
      --data-binary '{"settings": {"number_of_shards": 1, "number_of_replicas": 0}}' >/dev/null
  else
    echo "elasticsearch-setup: dashboard-canarytokens-v1 is missing although events exist; not created" >&2
  fi
fi
# APIARY#4474, #4475: where a token was put and its retirement are kept on its
# record and never searched on: stored, not indexed, so that a name an operator
# types (a date, say) cannot decide a field's type.
if curl -fs -o /dev/null "$es_url/dashboard-canarytokens-v1"; then
  curl -fsS -X PUT "$es_url/dashboard-canarytokens-v1/_mapping" -H 'Content-Type: application/json' \
    --data-binary '{"properties": {"placements": {"type": "object", "enabled": false}, "retirement": {"type": "object", "enabled": false}}}' >/dev/null
fi
# #5128: sigma-recheck marks a detection whose event does not match its rule.
curl -fsS -X PUT "$es_url/apiary-detections-v1/_mapping" -H 'Content-Type: application/json' \
  --data-binary '{"properties": {"detection": {"properties": {"withdrawn_at": {"type": "date"}, "withdrawn_reason": {"type": "keyword"}}}}}' >/dev/null

# 2. Enrich policies. A policy cannot be changed in place (and cannot be
# deleted while a pipeline uses it), so the definitions are versioned in the
# name; a new shape is a new -v2 policy, never an edit of this one. Only
# PUBLISHED CVE records and current (not revoked, not deprecated) ATT&CK
# techniques are in the lookup, so an id that is not in the official list
# simply finds nothing and is never stored as a validated id.
if ! curl -fs "$es_url/_enrich/policy/apiary-cve-v1" | grep -q '"apiary-cve-v1"'; then
  curl -fsS -X PUT "$es_url/_enrich/policy/apiary-cve-v1" -H 'Content-Type: application/json' \
    --data-binary '{"match": {"indices": "apiary-knowledge-cve-v1", "match_field": "id", "enrich_fields": ["state", "kev", "cvelist_version"], "query": {"term": {"valid": true}}}}' >/dev/null
fi
if ! curl -fs "$es_url/_enrich/policy/apiary-attack-v1" | grep -q '"apiary-attack-v1"'; then
  curl -fsS -X PUT "$es_url/_enrich/policy/apiary-attack-v1" -H 'Content-Type: application/json' \
    --data-binary '{"match": {"indices": "apiary-knowledge-attack-v1", "match_field": "id", "enrich_fields": ["name", "own_name", "subtechnique", "parent", "tactic_ids", "tactic_names", "domain", "attack_version"], "query": {"bool": {"filter": [{"term": {"kind": "technique"}}, {"term": {"current": true}}]}}}}' >/dev/null
fi
# Executing snapshots the source index into the policy's .enrich-* index; the
# sync re-executes after every load. Cheap on an unchanged source.
curl -fsS -X POST "$es_url/_enrich/policy/apiary-cve-v1/_execute?wait_for_completion=true" >/dev/null
curl -fsS -X POST "$es_url/_enrich/policy/apiary-attack-v1/_execute?wait_for_completion=true" >/dev/null
# #4339 feeds-2: reputation. Four policies over the indicator catalog (the feed
# rows: a range policy for source addresses, so a blocklist CIDR matches every
# address inside it; exact policies for payload SHA-256, JA3 and certificate
# SHA-1) and one over the lookup-service results. Fields are enriched into
# events by apiary-reputation-enrich below as ECS threat.enrichments.
rep_enrich_fields='["source", "type", "value", "verdict", "threat", "malware", "tags", "confidence", "reference", "ioc_version", "first_seen", "last_seen", "pulse_id", "pulse_name"]'
for rep_policy in "apiary-ioc-ip-v1:range:network" "apiary-ioc-sha256-v1:match:sha256" "apiary-ioc-ja3-v1:match:ja3" "apiary-ioc-certsha1-v1:match:cert_sha1"; do
  rep_name=${rep_policy%%:*}
  rep_rest=${rep_policy#*:}
  rep_kind=${rep_rest%%:*}
  rep_field=${rep_rest#*:}
  if ! curl -fs "$es_url/_enrich/policy/$rep_name" | grep -q "\"$rep_name\""; then
    curl -fsS -X PUT "$es_url/_enrich/policy/$rep_name" -H 'Content-Type: application/json' \
      --data-binary "{\"$rep_kind\": {\"indices\": \"apiary-knowledge-ioc-v1\", \"match_field\": \"$rep_field\", \"enrich_fields\": $rep_enrich_fields, \"query\": {\"exists\": {\"field\": \"$rep_field\"}}}}" >/dev/null
  fi
  curl -fsS -X POST "$es_url/_enrich/policy/$rep_name/_execute?wait_for_completion=true" >/dev/null
done
# v2 (#5521) carries expires_at: the snapshot ages between two executions, so
# the pipeline compares it at ingest. v1 stays where it exists, unused.
if ! curl -fs "$es_url/_enrich/policy/apiary-reputation-v2" | grep -q '"apiary-reputation-v2"'; then
  curl -fsS -X PUT "$es_url/_enrich/policy/apiary-reputation-v2" -H 'Content-Type: application/json' \
    --data-binary '{"match": {"indices": "apiary-knowledge-reputation-v1", "match_field": "indicator", "enrich_fields": ["source", "indicator_type", "found", "verdict", "score", "summary", "tags", "malware", "pulse_ids", "pulse_names", "source_version", "looked_up_at", "expires_at", "reference"], "query": {"term": {"found": true}}}}' >/dev/null
fi
curl -fsS -X POST "$es_url/_enrich/policy/apiary-reputation-v2/_execute?wait_for_completion=true" >/dev/null

# 3. The correlation fields every telemetry family carries, as one component
# template the event templates below compose. session.id is the cross-family
# session key (see the geoip-honeypot processor that writes it);
# vulnerability.* and threat.* are ECS, written only with validated ids;
# apiary.enrichment.* records which knowledge versions validated them, what
# was refused (an id not in the official list), and the pipeline schema the
# document went through (the backfill's progress marker).
correlation_properties='{"session": {"properties": {"id": {"type": "keyword"}}}, "vulnerability": {"properties": {"id": {"type": "keyword"}, "enumeration": {"type": "keyword"}}}, "threat": {"properties": {"framework": {"type": "keyword"}, "technique": {"properties": {"id": {"type": "keyword"}, "name": {"type": "keyword"}, "subtechnique": {"properties": {"id": {"type": "keyword"}, "name": {"type": "keyword"}}}}}, "tactic": {"properties": {"id": {"type": "keyword"}, "name": {"type": "keyword"}}}, "enrichments": {"properties": {"indicator": {"properties": {"type": {"type": "keyword"}, "name": {"type": "keyword", "ignore_above": 1024}, "ip": {"type": "ip"}, "provider": {"type": "keyword"}, "reference": {"type": "keyword", "ignore_above": 1024}, "description": {"type": "keyword", "ignore_above": 512}, "confidence": {"type": "keyword"}, "first_seen": {"type": "keyword"}, "last_seen": {"type": "keyword"}, "malware": {"type": "keyword"}, "pulse": {"properties": {"id": {"type": "keyword"}, "name": {"type": "keyword", "ignore_above": 512}}}}}, "matched": {"properties": {"atomic": {"type": "keyword", "ignore_above": 1024}, "field": {"type": "keyword"}, "index": {"type": "keyword"}, "type": {"type": "keyword"}}}, "feed": {"properties": {"name": {"type": "keyword"}, "version": {"type": "keyword"}, "kind": {"type": "keyword"}, "verdict": {"type": "keyword"}, "state": {"type": "keyword"}, "outdated_verdict": {"type": "keyword"}, "expires_at": {"type": "date"}, "score": {"type": "float"}, "looked_up_at": {"type": "keyword"}}}}}}}, "apiary": {"properties": {"reputation": {"properties": {"level": {"type": "keyword"}, "sources": {"type": "keyword"}, "count": {"type": "integer"}, "judged_at": {"type": "date"}, "outdated": {"properties": {"level": {"type": "keyword"}, "sources": {"type": "keyword"}, "count": {"type": "integer"}}}}}, "enrichment": {"properties": {"schema": {"type": "integer"}, "cve_sources": {"type": "keyword"}, "attck_sources": {"type": "keyword"}, "reputation_judged": {"type": "keyword"}, "rejected_cve": {"type": "keyword"}, "rejected_attck": {"type": "keyword"}, "cvelist_version": {"type": "keyword"}, "attack_version": {"type": "keyword"}}}}}}'
curl -fsS -X PUT "$es_url/_component_template/apiary-correlation-v1" -H 'Content-Type: application/json' \
  --data-binary "{\"template\": {\"mappings\": {\"properties\": $correlation_properties}}, \"_meta\": {\"issues\": \"#4075 #4076\"}}" >/dev/null

# Existing indices of every family get the same fields before any document
# carries them (a backfill otherwise maps them dynamically as text).
curl -fsS -X PUT "$es_url/honeypot-v2-*,suricata-v2-*,portbridge-v2-*,zeek-v1-*,zeek-proxy-v1-*,extracted-files-v1-*,huginn-v1-*,traefik-v1-*/_mapping?allow_no_indices=true&ignore_unavailable=true" \
  -H 'Content-Type: application/json' --data-binary "{\"properties\": $correlation_properties}" >/dev/null

# #5128: `zeek` is one flattened field. A wildcard on one of its keys searches
# every value of the document, a regular expression matches nothing and an
# address range is compared as text, without an error. The fields that the
# Sigma rules search are therefore copied into zeek_kw.*. Written fields need
# their mapping first, in the existing indices too: a dynamic mapping would
# make them text. Stored documents get the copies from
#   _update_by_query?pipeline=apiary-zeek-fields
# which runs this step only and leaves everything else in the document alone.
zeek_copy_properties='{"zeek_kw": {"properties": {"schema": {"type": "byte"}, "src_ip": {"type": "ip", "ignore_malformed": true}, "method": {"type": "keyword", "ignore_above": 1024}, "uri": {"type": "wildcard", "ignore_above": 32000}, "host": {"type": "wildcard", "ignore_above": 32000}, "user_agent": {"type": "wildcard", "ignore_above": 32000}, "referrer": {"type": "wildcard", "ignore_above": 32000}, "status_code": {"type": "keyword", "ignore_above": 1024}, "username": {"type": "wildcard", "ignore_above": 32000}, "password": {"type": "wildcard", "ignore_above": 32000}, "resp_mime_types": {"type": "keyword", "ignore_above": 1024}, "orig_mime_types": {"type": "keyword", "ignore_above": 1024}, "query": {"type": "wildcard", "ignore_above": 32000}, "answers": {"type": "wildcard", "ignore_above": 32000}, "qtype_name": {"type": "keyword", "ignore_above": 1024}, "rcode_name": {"type": "keyword", "ignore_above": 1024}, "operation": {"type": "wildcard", "ignore_above": 32000}, "service": {"type": "wildcard", "ignore_above": 32000}, "name": {"type": "wildcard", "ignore_above": 32000}, "path": {"type": "wildcard", "ignore_above": 32000}}}}'
curl -fsS -X PUT "$es_url/_component_template/apiary-zeek-fields-v1" -H 'Content-Type: application/json' \
  --data-binary "{\"template\": {\"mappings\": {\"properties\": $zeek_copy_properties}}, \"_meta\": {\"issues\": \"#5128\"}}" >/dev/null
curl -fsS -X PUT "$es_url/zeek-v1-*,zeek-proxy-v1-*/_mapping?allow_no_indices=true&ignore_unavailable=true" \
  -H 'Content-Type: application/json' --data-binary "{\"properties\": $zeek_copy_properties}" >/dev/null
curl -fsS -X PUT "$es_url/_ingest/pipeline/apiary-zeek-fields" \
  -H 'Content-Type: application/json' \
  --data-binary @- >/dev/null <<'JSON'
{
  "description": "#3911/#5128: copies single fields out of the flattened zeek object into zeek_kw.*",
  "processors": [
    {
      "script": {
        "lang": "painless",
        "ignore_failure": true,
        "description": "#3911/#5128: copy the zeek sub-fields the dashboard aggregates on and the Sigma rules search into zeek_kw.*, which the zeek templates map as real fields. A terms aggregation on a key of the flattened zeek field (zeek.ja4t) has to rebuild the global ordinals of the WHOLE zeek._keyed field after every refresh of a hot index: 8.1 of 9.6 s of tcp-stack-clusters on 2026-11-21. A dedicated keyword field has a handful of distinct values, so its ordinals build in milliseconds. Written only into zeek indices dated on or after params.from, i.e. indices created after the templates gained the zeek_kw mapping; an older index would map zeek_kw dynamically as text, and a terms aggregation on a text field fails that shard. zeek_kw.schema marks every zeek document of such an index, so a reader can send the documents without it (older indices) to the flattened path; from 2 on the document also has the fields the rules search. A list is copied as a list. zeek_kw.src_ip is source.ip, or the address Zeek saw where this pipeline's caller removed a private or own one from source.ip: a rule for sources that are not private must see it. Values are stored as strings, as the flattened field already returns them (iec104 type_id is a number in the log).",
        "params": {
          "from": "2026.11.21",
          "schema": 2,
          "fields": [
            "ja4t",
            "ja4l",
            "ja4ls",
            "func",
            "function_name",
            "fc_request",
            "type_id",
            "method",
            "uri",
            "host",
            "user_agent",
            "referrer",
            "status_code",
            "username",
            "password",
            "resp_mime_types",
            "orig_mime_types",
            "query",
            "answers",
            "qtype_name",
            "rcode_name",
            "operation",
            "service",
            "name",
            "path"
          ]
        },
        "source": "if (ctx.zeek instanceof Map && ctx._index != null) { String ix = ctx._index.toString(); if ((ix.startsWith('zeek-v1-') || ix.startsWith('zeek-proxy-v1-')) && ix.length() > 10) { String d = ix.substring(ix.length() - 10); if (d.length() == 10 && d.charAt(4) == (char) '.' && d.charAt(7) == (char) '.' && d.compareTo(params.from) >= 0) { Map kw = new HashMap(); kw.put('schema', params.schema); for (String f : params.fields) { def v = ctx.zeek.get(f); if (v instanceof List) { List out = new ArrayList(); for (def e : v) { if (e != null && !(e instanceof Map) && !(e instanceof List)) { out.add(e.toString()); } } if (!out.isEmpty()) { kw.put(f, out); } } else if (v != null && !(v instanceof Map)) { kw.put(f, v.toString()); } } def src = ctx.source instanceof Map ? ctx.source.ip : null; if (src == null) { src = ctx.zeek.get('id.orig_h'); } if (src != null) { kw.put('src_ip', src.toString()); } ctx.zeek_kw = kw; } } }"
      }
    }
  ]
}
JSON

# 4. apiary-threat-enrich: CVE and ATT&CK ids from every deterministic source
# a document has, validated against the knowledge lists, written as ECS.
# Called by geoip-honeypot (every telemetry family) and as llm-analysis's
# default pipeline (the LLM's mitre_attack list: qwen3:14b invented 67
# ATT&CK ids in the #4245 benchmark, so a model's id is stored as threat.* only
# when ATT&CK lists it; the model's own list stays untouched in mitre_attack).
#
# Candidate sources, each recorded in apiary.enrichment.*_sources:
#   suricata-rule       suricata.eve.alert.metadata.cve / mitre_technique_id
#                       (ET rule metadata; "CVE_2023_46805_CVE_2024_21887"
#                       holds two ids)
#   suricata-signature  "CVE-YYYY-NNNN" in the alert signature text
#   sensor              honeypot.cve, honeypot.data.cve (dionaea writes the
#                       MS17-010 family as a range, "CVE-2017-0143..CVE-2017-0148",
#                       expanded when it spans at most 16 ids of one year),
#                       honeypot.canonical_attck_techniques (ip-enrichment's
#                       rule classifier, attck.rs)
#   pattern             an exploit-specific request fragment from params.patterns
#                       (each one names exactly one vulnerability; every id in
#                       the table is itself validated like any other candidate)
#   llm                 llm-analysis mitre_attack
# A sub-technique (T1059.004) is stored under threat.technique.subtechnique.*
# and its parent (T1059) under threat.technique.*, as ECS defines them. Tactics
# come from ATT&CK's own technique -> tactic mapping, never from the source, so
# a rule that names a tactic the technique does not belong to cannot put it on
# the document. Re-running the pipeline (a backfill, a knowledge update)
# recomputes the fields from scratch.
threat_pipeline_body="$(cat <<'JSON'
{
  "description": "#4076: validated CVE and MITRE ATT&CK ids (ECS vulnerability.* / threat.*) from rule metadata, sensor detections, exploit patterns and LLM output",
  "processors": [
    {
      "script": {
        "lang": "painless",
        "tag": "threat-candidates",
        "params": {
          "max_blob": 16384,
          "patterns": [
            ["${jndi:", "CVE-2021-44228"],
            ["() { :; };", "CVE-2014-6271"],
            ["() { :;};", "CVE-2014-6271"],
            ["/vendor/phpunit/phpunit/src/util/php/eval-stdin.php", "CVE-2017-9841"],
            ["/cgi-bin/.%2e/", "CVE-2021-41773"],
            ["/icons/.%2e/", "CVE-2021-41773"],
            ["/cgi-bin/%%32%65%%32%65/", "CVE-2021-42013"],
            ["/remote/fgt_lang?lang=/../../../..//////////dev/cmdb/sslvpn_websession", "CVE-2018-13379"],
            ["/+cscot+/translation-table?type=mst&textdomain=/%2bcscoe%2b/portal_inc.lua", "CVE-2020-3452"],
            ["/tmui/login.jsp/..;/tmui/", "CVE-2020-5902"],
            ["/vpn/../vpns/", "CVE-2019-19781"],
            ["/cgi-bin/luci/;stok=/locale", "CVE-2023-1389"],
            ["/gponform/diag_form?images/", "CVE-2018-10561"],
            ["class.module.classloader", "CVE-2022-22965"],
            ["/wp-content/plugins/wp-file-manager/lib/php/connector.minimal.php", "CVE-2020-25213"],
            ["\\think\\app/invokefunction", "CVE-2018-20062"],
            ["/_ignition/execute-solution", "CVE-2021-3129"],
            ["/api/v2/cmdb/system/admin/", "CVE-2022-40684"],
            ["/php-cgi/php-cgi.exe?%add+allow_url_include", "CVE-2024-4577"]
          ]
        },
        "source": "void addId(Map t, String key, String srcKey, String id, String src) { if (!t.containsKey(key)) { t.put(key, new ArrayList()); t.put(srcKey, new ArrayList()); } if (!t.get(key).contains(id)) { t.get(key).add(id); } if (!t.get(srcKey).contains(src)) { t.get(srcKey).add(src); } } List cves(String raw) { List out = new ArrayList(); if (raw == null) { return out; } String s = raw.toUpperCase(); int i = s.indexOf('CVE'); while (i >= 0) { int j = i + 3; if (j < s.length() && (s.charAt(j) == (char) '-' || s.charAt(j) == (char) '_')) { j++; int ys = j; while (j < s.length() && Character.isDigit(s.charAt(j))) { j++; } if (j - ys == 4 && j < s.length() && (s.charAt(j) == (char) '-' || s.charAt(j) == (char) '_')) { String year = s.substring(ys, j); j++; int ns = j; while (j < s.length() && Character.isDigit(s.charAt(j))) { j++; } int nl = j - ns; if (nl >= 4 && nl <= 7) { out.add('CVE-' + year + '-' + s.substring(ns, j)); } } } i = s.indexOf('CVE', i + 3); } if (out.size() == 2 && s.indexOf('..') >= 0) { String a = out.get(0); String b = out.get(1); if (a.substring(4, 8) == b.substring(4, 8)) { String an = a.substring(9); String bn = b.substring(9); long lo = Long.parseLong(an); long hi = Long.parseLong(bn); if (hi > lo && hi - lo <= 16) { out = new ArrayList(); for (long n = lo; n <= hi; n++) { String num = String.valueOf(n); while (num.length() < an.length()) { num = '0' + num; } out.add('CVE-' + a.substring(4, 8) + '-' + num); } } } } return out; } void addCves(Map t, def v, String src) { if (v == null) { return; } if (v instanceof List) { for (def x : v) { if (x != null) { for (String c : cves(x.toString())) { addId(t, 'cve', 'cve_src', c, src); } } } } else { for (String c : cves(v.toString())) { addId(t, 'cve', 'cve_src', c, src); } } } boolean techniqueShape(String s) { if (s.length() != 5 && s.length() != 9) { return false; } if (s.charAt(0) != (char) 'T') { return false; } for (int k = 1; k < 5; k++) { if (!Character.isDigit(s.charAt(k))) { return false; } } if (s.length() == 9) { if (s.charAt(5) != (char) '.') { return false; } for (int k = 6; k < 9; k++) { if (!Character.isDigit(s.charAt(k))) { return false; } } } return true; } void addTechniques(Map t, def v, String src) { if (v == null) { return; } List vals = v instanceof List ? v : [v]; for (def x : vals) { if (x == null) { continue; } String s = x.toString().trim().toUpperCase(); if (techniqueShape(s)) { addId(t, 'attck', 'attck_src', s, src); if (s.length() == 9) { addId(t, 'attck', 'attck_src', s.substring(0, 5), src); } } else if (s != '') { if (!t.containsKey('attck_bad')) { t.put('attck_bad', new ArrayList()); } if (!t.get('attck_bad').contains(s) && t.get('attck_bad').size() < 32) { t.get('attck_bad').add(s); } } } } void blob(def v, StringBuilder sb, int max, int depth) { if (sb.length() >= max || depth > 4 || v == null) { return; } if (v instanceof Map) { for (def e : v.entrySet()) { blob(e.getValue(), sb, max, depth + 1); } } else if (v instanceof List) { for (def x : v) { blob(x, sb, max, depth + 1); } } else if (v instanceof String) { sb.append(' '); sb.append(v); } } if (ctx.vulnerability instanceof Map) { ctx.vulnerability.remove('id'); ctx.vulnerability.remove('enumeration'); if (ctx.vulnerability.isEmpty()) { ctx.remove('vulnerability'); } } if (ctx.threat instanceof Map) { def listed = ctx.threat.enrichments; ctx.remove('threat'); if (listed != null) { ctx.threat = new HashMap(); ctx.threat.enrichments = listed; } } if (ctx.apiary instanceof Map && ctx.apiary.enrichment instanceof Map) { for (String k : ['cve_sources', 'attck_sources', 'rejected_cve', 'rejected_attck', 'cvelist_version', 'attack_version']) { ctx.apiary.enrichment.remove(k); } } Map t = new HashMap(); if (ctx.suricata instanceof Map && ctx.suricata.eve instanceof Map && ctx.suricata.eve.alert instanceof Map) { def al = ctx.suricata.eve.alert; if (al.metadata instanceof Map) { addCves(t, al.metadata.cve, 'suricata-rule'); addTechniques(t, al.metadata.mitre_technique_id, 'suricata-rule'); } if (al.signature != null) { String sig = al.signature.toString(); if (sig.toUpperCase().indexOf('CVE-') >= 0) { addCves(t, sig, 'suricata-signature'); } } } if (ctx.honeypot instanceof Map) { def h = ctx.honeypot; addCves(t, h.cve, 'sensor'); if (h.data instanceof Map) { addCves(t, h.data.cve, 'sensor'); } addTechniques(t, h.canonical_attck_techniques, 'sensor'); StringBuilder sb = new StringBuilder(); blob(h, sb, params.max_blob, 0); if (sb.length() > 0) { String low = sb.toString().toLowerCase(); for (def p : params.patterns) { if (low.indexOf(p[0].toLowerCase()) >= 0) { addId(t, 'cve', 'cve_src', p[1], 'pattern'); } } } } if (ctx.event instanceof Map && ctx.event.log4shell == true) { addId(t, 'cve', 'cve_src', 'CVE-2021-44228', 'pattern'); } if (ctx.mitre_attack != null && ctx.doc_type != null) { addTechniques(t, ctx.mitre_attack, 'llm'); } if (!t.isEmpty()) { ctx._apiary_tmp = t; }"
      }
    },
    {
      "enrich": {
        "tag": "cve-lookup",
        "policy_name": "apiary-cve-v1",
        "field": "_apiary_tmp.cve",
        "target_field": "_apiary_tmp.cve_hits",
        "max_matches": 64,
        "ignore_missing": true,
        "ignore_failure": true,
        "if": "ctx._apiary_tmp != null && ctx._apiary_tmp.cve != null"
      }
    },
    {
      "enrich": {
        "tag": "attck-lookup",
        "policy_name": "apiary-attack-v1",
        "field": "_apiary_tmp.attck",
        "target_field": "_apiary_tmp.attck_hits",
        "max_matches": 64,
        "ignore_missing": true,
        "ignore_failure": true,
        "if": "ctx._apiary_tmp != null && ctx._apiary_tmp.attck != null"
      }
    },
    {
      "script": {
        "lang": "painless",
        "tag": "threat-finalize",
        "source": "List asList(def v) { if (v == null) { return new ArrayList(); } if (v instanceof List) { return v; } List l = new ArrayList(); l.add(v); return l; } def t = ctx._apiary_tmp; if (t == null) { return; } if (ctx.apiary == null) { ctx.apiary = new HashMap(); } if (ctx.apiary.enrichment == null) { ctx.apiary.enrichment = new HashMap(); } def en = ctx.apiary.enrichment; if (t.cve != null) { TreeSet ok = new TreeSet(); String ver = null; for (def h : asList(t.cve_hits)) { if (h != null && h.id != null) { ok.add(h.id); ver = h.cvelist_version; } } if (!ok.isEmpty()) { if (ctx.vulnerability == null) { ctx.vulnerability = new HashMap(); } ctx.vulnerability.id = new ArrayList(ok); ctx.vulnerability.enumeration = 'CVE'; en.cvelist_version = ver; en.cve_sources = t.cve_src; } List bad = new ArrayList(); for (def c : t.cve) { if (!ok.contains(c)) { bad.add(c); } } if (!bad.isEmpty()) { en.rejected_cve = bad; } } if (t.attck != null || t.attck_bad != null) { Map byId = new HashMap(); String ver = null; for (def h : asList(t.attck_hits)) { if (h != null && h.id != null) { byId.put(h.id, h); ver = h.attack_version; } } List tid = new ArrayList(); List tname = new ArrayList(); List sid = new ArrayList(); List sname = new ArrayList(); List taid = new ArrayList(); List taname = new ArrayList(); List bad = new ArrayList(); if (t.attck_bad != null) { bad.addAll(t.attck_bad); } List ids = t.attck == null ? new ArrayList() : new ArrayList(t.attck); Collections.sort(ids); for (def id : ids) { def h = byId.get(id); if (h == null) { bad.add(id); continue; } if (h.subtechnique == true) { if (!byId.containsKey(h.parent)) { bad.add(id); continue; } if (!sid.contains(id)) { sid.add(id); sname.add(h.name); } } else if (!tid.contains(id)) { tid.add(id); tname.add(h.name); } List ti = asList(h.tactic_ids); List tn = asList(h.tactic_names); for (int k = 0; k < ti.size(); k++) { if (!taid.contains(ti.get(k))) { taid.add(ti.get(k)); taname.add(k < tn.size() ? tn.get(k) : ti.get(k)); } } } if (!tid.isEmpty()) { Map th = new HashMap(); th.framework = 'MITRE ATT&CK'; Map tech = new HashMap(); tech.id = tid; tech.name = tname; if (!sid.isEmpty()) { Map sub = new HashMap(); sub.id = sid; sub.name = sname; tech.subtechnique = sub; } th.technique = tech; Map tac = new HashMap(); tac.id = taid; tac.name = taname; th.tactic = tac; if (ctx.threat != null && ctx.threat.enrichments != null) { th.enrichments = ctx.threat.enrichments; } ctx.threat = th; en.attack_version = ver; en.attck_sources = t.attck_src; } if (!bad.isEmpty()) { en.rejected_attck = bad; } } if (en.isEmpty()) { ctx.apiary.remove('enrichment'); } if (ctx.apiary.isEmpty()) { ctx.remove('apiary'); } ctx.remove('_apiary_tmp');"
      }
    },
    {
      "remove": {
        "field": "_apiary_tmp",
        "ignore_missing": true,
        "ignore_failure": true
      }
    }
  ]
}
JSON
)"
curl -fsS -X PUT "$es_url/_ingest/pipeline/apiary-threat-enrich" \
  -H 'Content-Type: application/json' \
  --data-binary "$threat_pipeline_body" >/dev/null

# 4b. #4339 feeds-2: apiary-reputation-enrich. Tags every event whose source
# address, payload SHA-256, JA3 or TLS certificate is listed by an upstream feed
# (the range policy matches a source address against blocklist CIDRs) or has a
# lookup-service verdict, as ECS threat.enrichments (one entry per source:
# indicator, matched field, feed name + version, verdict, score) plus the
# roll-up apiary.reputation.{level,sources,count}. A fleet address
# (__ES_HOME_NET_JSON__ and the public address) is never tagged. The pipeline
# is called by geoip-honeypot with ignore_failure: an enrichment problem never
# costs an event.
# #5655: an event keeps what was known when it was stored. Each address and
# hash is judged once, when the event first has it, and listed in
# apiary.enrichment.reputation_judged; a later run of the default pipeline (a
# worker's update, a backfill) leaves the tags as they are. An address written
# by such an update (the visitor behind a relay) is judged then. Only a call
# that names apiary-reputation-rejudge recomputes. geoip-honeypot gives every
# event the list, empty, on its first run; an event stored before this has
# none, and stays as it is, tagged or not.
# A lookup answer past its expiry at ingest (#5521, #4541) is never taken for a
# current one. A warning stays on the event, marked and dated: feed.state
# "outdated", feed.outdated_verdict (no feed.verdict) and feed.expires_at, and in
# the roll-up apiary.reputation.outdated.{level,sources,count}. level, sources
# and count beside it are current answers only, and no "benign" level is written
# over an outdated warning. An outdated "clean" answer is left out.
# "Past" is judged at the time the event was first tagged, kept in
# apiary.reputation.judged_at. An expiry that cannot be read counts as past.
# Placeholders are substituted like geoip-honeypot's.
reputation_pipeline_body="$(cat <<'JSON'
{
  "description": "#4339 feeds-2: upstream feed matches and lookup-service verdicts as ECS threat.enrichments",
  "processors": [
    {
      "script": {
        "lang": "painless",
        "tag": "reputation-candidates",
        "params": {"home_net": __ES_HOME_NET_JSON__, "public_ip": "__ES_PUBLIC_IP__"},
        "source": "List ranges_of(def p) { List out = new ArrayList(); for (def e : p.home_net) { if (e.toString().contains('/')) { try { out.add(new CIDR(e.toString())); } catch (Exception x) {} } } return out; } boolean is_ours(String ip, def p, List ranges) { if (ip == null || ip == '') return false; if (ip.toLowerCase().startsWith('::ffff:') && ip.contains('.')) ip = ip.substring(7); if (ip == p.public_ip || p.home_net.contains(ip)) return true; for (CIDR range : ranges) { try { if (range.contains(ip)) return true; } catch (Exception x) {} } return false; } Map t = new HashMap(); String ip = null; def s = ctx.source; if (s instanceof Map && s.ip != null) { ip = s.ip.toString(); } if (ip == null && ctx.honeypot instanceof Map && ctx.honeypot.src_ip != null) { ip = ctx.honeypot.src_ip.toString(); } if (is_ours(ip, params, ranges_of(params))) { ip = null; } if (ip != null) { t.put('ip', ip); } def f = ctx.file; if (f instanceof Map && f.hash instanceof Map && f.hash.sha256 != null) { def h = f.hash.sha256; if (h instanceof List) { h = h.size() > 0 ? h.get(0) : null; } if (h != null) { t.put('sha256', h.toString().toLowerCase()); } } def sur = ctx.suricata; if (sur instanceof Map && sur.eve instanceof Map && sur.eve.tls instanceof Map) { def tl = sur.eve.tls; if (tl.ja3 instanceof Map && tl.ja3.hash != null) { t.put('ja3', tl.ja3.hash.toString().toLowerCase()); } if (tl.fingerprint != null) { t.put('cert', tl.fingerprint.toString().toLowerCase().replace(':', '')); } } t.put('all', new ArrayList(t.values())); if (ctx._apiary_rejudge == null) { def a = ctx.apiary instanceof Map ? ctx.apiary : null; def seen = a != null && a.enrichment instanceof Map ? a.enrichment.reputation_judged : null; if (seen == null) { return; } for (String k : ['ip', 'sha256', 'ja3', 'cert']) { def v = t.get(k); if (v != null && (seen instanceof List ? seen.contains(v) : seen == v)) { t.remove(k); } } } if (t.size() > 1) { ctx._apiary_rep = t; }"
      }
    },
    {
      "set": {
        "tag": "reputation-now",
        "field": "_apiary_rep.now",
        "value": "{{{_ingest.timestamp}}}",
        "if": "ctx._apiary_rep != null"
      }
    },
    {
      "enrich": {
        "tag": "ip-feeds",
        "policy_name": "apiary-ioc-ip-v1",
        "field": "_apiary_rep.ip",
        "target_field": "_apiary_rep.ip_ioc",
        "max_matches": 16,
        "ignore_missing": true,
        "ignore_failure": true,
        "if": "ctx._apiary_rep != null && ctx._apiary_rep.ip != null"
      }
    },
    {
      "enrich": {
        "tag": "ip-lookups",
        "policy_name": "apiary-reputation-v2",
        "field": "_apiary_rep.ip",
        "target_field": "_apiary_rep.ip_rep",
        "max_matches": 16,
        "ignore_missing": true,
        "ignore_failure": true,
        "if": "ctx._apiary_rep != null && ctx._apiary_rep.ip != null"
      }
    },
    {
      "enrich": {
        "tag": "sha256-feeds",
        "policy_name": "apiary-ioc-sha256-v1",
        "field": "_apiary_rep.sha256",
        "target_field": "_apiary_rep.sha_ioc",
        "max_matches": 16,
        "ignore_missing": true,
        "ignore_failure": true,
        "if": "ctx._apiary_rep != null && ctx._apiary_rep.sha256 != null"
      }
    },
    {
      "enrich": {
        "tag": "sha256-lookups",
        "policy_name": "apiary-reputation-v2",
        "field": "_apiary_rep.sha256",
        "target_field": "_apiary_rep.sha_rep",
        "max_matches": 16,
        "ignore_missing": true,
        "ignore_failure": true,
        "if": "ctx._apiary_rep != null && ctx._apiary_rep.sha256 != null"
      }
    },
    {
      "enrich": {
        "tag": "ja3-feeds",
        "policy_name": "apiary-ioc-ja3-v1",
        "field": "_apiary_rep.ja3",
        "target_field": "_apiary_rep.ja3_ioc",
        "max_matches": 16,
        "ignore_missing": true,
        "ignore_failure": true,
        "if": "ctx._apiary_rep != null && ctx._apiary_rep.ja3 != null"
      }
    },
    {
      "enrich": {
        "tag": "cert-feeds",
        "policy_name": "apiary-ioc-certsha1-v1",
        "field": "_apiary_rep.cert",
        "target_field": "_apiary_rep.cert_ioc",
        "max_matches": 16,
        "ignore_missing": true,
        "ignore_failure": true,
        "if": "ctx._apiary_rep != null && ctx._apiary_rep.cert != null"
      }
    },
    {
      "script": {
        "lang": "painless",
        "tag": "reputation-finalize",
        "source": "List asList(def v) { if (v == null) { return new ArrayList(); } if (v instanceof List) { return v; } List l = new ArrayList(); l.add(v); return l; } int rank(String v) { if (v == 'malicious') { return 3; } if (v == 'suspicious') { return 2; } if (v == 'benign') { return 1; } return 0; } void put(Map m, String k, def v) { if (v != null) { m.put(k, v); } } def t = ctx._apiary_rep; boolean again = ctx._apiary_rejudge != null; if (t == null && !again) { return; } def judged = !again && ctx.apiary instanceof Map && ctx.apiary.reputation instanceof Map && ctx.apiary.reputation.judged_at != null ? ctx.apiary.reputation.judged_at : (t != null ? t.now : null); List out = new ArrayList(); if (!again && ctx.threat instanceof Map) { List fresh = new ArrayList(); for (String k : ['ip', 'sha256', 'ja3', 'cert']) { if (t.get(k) != null) { fresh.add(t.get(k)); } } for (def e : asList(ctx.threat.enrichments)) { def at = e.matched.atomic; if (t.all.contains(at) && !fresh.contains(at)) { out.add(e); } } } int best = 0; int current = 0; TreeSet srcs = new TreeSet(); int oldBest = 0; int old = 0; TreeSet oldSrcs = new TreeSet(); if (t != null) { List plan = new ArrayList(); plan.add(['ip_ioc', 'ip', 'source.ip', 'feed', 'ip']); plan.add(['ip_rep', 'ip', 'source.ip', 'lookup', 'ip']); plan.add(['sha_ioc', 'sha256', 'file.hash.sha256', 'feed', 'file']); plan.add(['sha_rep', 'sha256', 'file.hash.sha256', 'lookup', 'file']); plan.add(['ja3_ioc', 'ja3', 'suricata.eve.tls.ja3.hash', 'feed', 'ja3-fingerprint']); plan.add(['cert_ioc', 'cert', 'suricata.eve.tls.fingerprint', 'feed', 'x509-certificate']); for (def p : plan) { def hits = asList(t.get(p.get(0))); def atomic = t.get(p.get(1)); String kind = p.get(3); if (atomic == null) { continue; } for (def h : hits) { if (h == null) { continue; } String verdict = h.verdict == null ? 'malicious' : h.verdict.toString(); if (verdict == 'unknown') { continue; } boolean lapsed = false; if (kind == 'lookup' && h.expires_at != null) { try { lapsed = !ZonedDateTime.parse(h.expires_at.toString()).isAfter(ZonedDateTime.parse(judged.toString())); } catch (Exception x) { lapsed = true; } } if (lapsed && rank(verdict) < 2) { continue; } String src = h.source == null ? 'unknown' : h.source.toString(); def ver = kind == 'feed' ? h.ioc_version : h.source_version; Map ind = new HashMap(); ind.put('type', p.get(4)); ind.put('name', atomic); ind.put('provider', src); if (p.get(4) == 'ip') { ind.put('type', atomic.contains(':') ? 'ipv6-addr' : 'ipv4-addr'); ind.put('ip', atomic); } put(ind, 'reference', h.reference); put(ind, 'description', kind == 'feed' ? h.threat : h.summary); if (h.confidence != null) { ind.put('confidence', h.confidence.toString()); } put(ind, 'first_seen', h.first_seen); put(ind, 'last_seen', h.last_seen); List mal = asList(h.malware); if (!mal.isEmpty()) { ind.put('malware', mal); } List pulses = new ArrayList(); if (h.pulse_id != null) { Map pu = new HashMap(); pu.put('id', h.pulse_id); put(pu, 'name', h.pulse_name); pulses.add(pu); } List pids = asList(h.pulse_ids); List pn = asList(h.pulse_names); for (int i = 0; i < pids.size(); i++) { Map pu = new HashMap(); pu.put('id', pids.get(i)); if (i < pn.size()) { pu.put('name', pn.get(i)); } pulses.add(pu); } if (!pulses.isEmpty()) { ind.put('pulse', pulses); } Map mt = new HashMap(); mt.put('atomic', atomic); mt.put('field', p.get(2)); String mi = 'apiary-knowledge-reputation-v1'; if (kind == 'feed') { mi = 'apiary-knowledge-ioc-v1'; } mt.put('index', mi); mt.put('type', 'indicator_match_rule'); Map fd = new HashMap(); fd.put('name', src); put(fd, 'version', ver); fd.put('kind', kind); if (lapsed) { fd.put('state', 'outdated'); fd.put('outdated_verdict', verdict); put(fd, 'expires_at', h.expires_at); } else { fd.put('verdict', verdict); } put(fd, 'score', h.score); put(fd, 'looked_up_at', h.looked_up_at); Map it = new HashMap(); it.put('indicator', ind); it.put('matched', mt); it.put('feed', fd); out.add(it); } } } for (def e : out) { def f = e.feed; if (f.state == 'outdated') { oldSrcs.add(f.name); old++; if (rank(f.outdated_verdict) > oldBest) { oldBest = rank(f.outdated_verdict); } } else { srcs.add(f.name); current++; if (rank(f.verdict) > best) { best = rank(f.verdict); } } } if (!out.isEmpty()) { if (ctx.threat == null) { ctx.threat = new HashMap(); } ctx.threat.enrichments = out; if (ctx.apiary == null) { ctx.apiary = new HashMap(); } Map r = new HashMap(); if (current > 0) { if (best >= 2 || old == 0) { r.put('level', best >= 3 ? 'malicious' : best == 2 ? 'suspicious' : 'benign'); } r.put('sources', new ArrayList(srcs)); r.put('count', current); } if (old > 0) { Map o = new HashMap(); o.put('level', oldBest >= 3 ? 'malicious' : 'suspicious'); o.put('sources', new ArrayList(oldSrcs)); o.put('count', old); r.put('outdated', o); } r.put('judged_at', judged); ctx.apiary.reputation = r; } else { if (ctx.threat instanceof Map) { ctx.threat.remove('enrichments'); } if (ctx.apiary instanceof Map) { ctx.apiary.remove('reputation'); } } if (t != null && !t.all.isEmpty()) { if (ctx.apiary == null) { ctx.apiary = new HashMap(); } if (ctx.apiary.enrichment == null) { ctx.apiary.enrichment = new HashMap(); } List marks = again ? new ArrayList() : new ArrayList(asList(ctx.apiary.enrichment.reputation_judged)); for (def v : t.all) { if (!marks.contains(v)) { marks.add(v); } } ctx.apiary.enrichment.reputation_judged = marks; } ctx.remove('_apiary_rep');"
      }
    }
  ]
}
JSON
)"
curl -fsS -X PUT "$es_url/_ingest/pipeline/apiary-reputation-enrich" \
  -H 'Content-Type: application/json' \
  --data-binary "$(printf '%s' "$reputation_pipeline_body" |
    sed "s#__ES_HOME_NET_JSON__#$es_home_net_json#" |
    sed "s#__ES_PUBLIC_IP__#$es_public_ip#")" >/dev/null

# #5655: the one way to judge a stored event again, by today's lists and
# answers. A call has to name it (_update_by_query?pipeline=...), which also
# keeps the index's default_pipeline out of that run.
curl -fsS -X PUT "$es_url/_ingest/pipeline/apiary-reputation-rejudge" \
  -H 'Content-Type: application/json' \
  --data-binary '{"description": "#5655: recompute the reputation tags of stored events, only when a call names this pipeline", "processors": [{"set": {"field": "_apiary_rejudge", "value": true}}, {"pipeline": {"name": "apiary-reputation-enrich"}}, {"remove": {"field": "_apiary_rejudge"}}]}' >/dev/null

# llm-analysis is created by the llm-worker, not by a template here, so its
# default pipeline and the correlation mapping are set on the live index when
# it exists (a later run of this script repeats it after a re-creation).
if curl -fs -o /dev/null "$es_url/llm-analysis"; then
  curl -fsS -X PUT "$es_url/llm-analysis/_mapping" -H 'Content-Type: application/json' \
    --data-binary "{\"properties\": $correlation_properties}" >/dev/null
  curl -fsS -X PUT "$es_url/llm-analysis/_settings" -H 'Content-Type: application/json' \
    --data-binary '{"index.default_pipeline": "apiary-threat-enrich"}' >/dev/null
fi

# The pipeline body below is a single-quoted heredoc (no shell expansion --
# it contains its own literal ${...} sequences, e.g. the Log4Shell
# deobfuscation script further down, that an unquoted heredoc would mangle
# trying to expand as shell parameters). __ES_HOME_NET_JSON__ is a plain
# text placeholder substituted via sed afterward instead, so the dynamic
# home_net value never has to survive shell parameter expansion.
# One guard in the script below is not obvious and must not be "simplified":
# the Zeek branch derives source.ip from id.orig_h *only when*
# network.relay_ip is absent.
#
# zeek-proxy watches wg0, where id.orig_h is always the tunnel (10.8.0.1),
# so the attacker has to be resolved afterwards from portbridge's record of
# the same flow (see backend-service/src/zeek_proxy_attribution.rs). This
# pipeline is a default_pipeline, and a default_pipeline runs on _update as
# well as on index -- so without the guard it re-derives source.ip from
# id.orig_h immediately after the attribution writes the real attacker, and
# silently undoes it. The failure is invisible from the writer's side: the
# update returns "result":"updated" with a bumped _version, and only
# network.* survives, because nothing here touches those fields.
#
# #2978: every port a sensor writes into the honeypot.* namespace goes
# through norm_port() before it reaches ctx.source.port/ctx.destination.port.
# beelzebub's `Init service` records carry honeypot.port as a Go listen
# address (":8880", ":389"), which used to be copied verbatim; destination.port
# maps as `integer`, so Elasticsearch dropped the value from the index and no
# aggregation could see it, while the string stayed in `_source` -- where
# ml-worker reads it, and where a bare int(":8880") crash-looped the whole
# worker for five hours. norm_port takes the segment after the last colon
# (so "0.0.0.0:389" and "[::]:8880" work too), range-checks it, and yields
# null for anything unparseable, which the callers treat exactly like an
# absent field. Suricata/Zeek/portbridge/huginn ports are left alone: those
# namespaces are produced by typed emitters, not free-form sensor logs.
#
# #3560: source.ip is promoted ONCE, here at write time, so every
# source.ip-keyed view and aggregation sees the attacker. Candidates, in
# order: an existing source.ip, honeypot.src_ip, then dionaea's
# honeypot.data.{connection,parent,child}.remote_ip; the FIRST NON-FLEET one
# wins (a fleet src_ip never shadows a public nested address). This mirrors
# backend-service/src/events.rs attacker_ip / is_fleet_address exactly:
# loopback (127/8, ::1), unspecified, RFC1918, link-local (169.254/16,
# fe80::/10), unique-local (fc00::/7) and the deployment's own addresses
# (ES_HOME_NET, single addresses and ranges, and PUBLIC_IP here,
# HONEYPOT_SELF_IPS in the backend). A network monitor's record keeps the address
# it lost in network.fleet_source: our own hosts are never located. The fleet address that
# was passed over (or the one dropped when nothing public exists) is kept in
# honeypot.fleet_peer, and a promotion adds the tag `source_ip_promoted`.
# The geoip processors below are keyed on the promoted source.ip (and, for Suricata, destination.ip), so they run
# on the promoted address. The pipeline is idempotent (an existing public
# source.ip is kept), which is what makes scripts/backfill-source-ip.sh safe
# to re-run. This PUT is idempotent: re-running the script installs the
# current definition over the old one.
geoip_pipeline_body="$(cat <<'JSON'
{
  "description": "Geo + ASN enrichment for Suricata and honeypot events (local GeoLite2 files)",
  "processors": [
    {
      "script": {
        "lang": "painless",
        "ignore_failure": true,
        "params": {"probe_ips": "__ES_PROBE_IPS__", "home_net": __ES_HOME_NET_JSON__, "public_ip": "__ES_PUBLIC_IP__", "entrypoint_ports": {"web": 80, "websecure": 443, "traefik-oidc": 8081, "dashboard-oidc": 8082, "traefik-local": 8080}, "zeek_tcp_logs": ["ssl", "ssh", "http", "ftp", "rdp", "rfb", "ntlm", "ldap", "mysql", "smb_mapping", "smb_files", "smb_cmd", "ja4ssh", "smtp", "irc", "mqtt_connect", "mqtt_publish", "mqtt_subscribe", "modbus", "modbus_detailed", "s7comm", "cotp"]},
        "source": "List ranges_of(def p) { List out = new ArrayList(); for (def e : p.home_net) { if (e.toString().contains('/')) { try { out.add(new CIDR(e.toString())); } catch (Exception x) {} } } return out; } boolean is_ours(String ip, def p, List ranges) { if (ip == null || ip == '') return false; if (ip.toLowerCase().startsWith('::ffff:') && ip.contains('.')) ip = ip.substring(7); if (ip == p.public_ip || p.home_net.contains(ip)) return true; for (CIDR range : ranges) { try { if (range.contains(ip)) return true; } catch (Exception x) {} } return false; } boolean is_fleet(String ip, def p, List ranges) { if (ip == '') return false; if (ip == '::1' || ip == '::' || ip == '0.0.0.0' || ip.startsWith('127.')) return true; if (is_ours(ip, p, ranges)) return true; if (ip.toLowerCase().startsWith('::ffff:') && ip.contains('.')) ip = ip.substring(7); if (ip.startsWith('10.') || ip.startsWith('192.168.') || ip.startsWith('169.254.')) return true; if (ip.startsWith('172.')) { int fdot = ip.indexOf('.', 4); if (fdot > 4) { try { int foct = Integer.parseInt(ip.substring(4, fdot)); if (foct >= 16 && foct <= 31) return true; } catch (Exception e) {} } return false; } int fc = ip.indexOf(':'); if (fc == 4) { String seg = ip.toLowerCase().substring(0, 4); if (seg.startsWith('fc') || seg.startsWith('fd') || seg.startsWith('fe8') || seg.startsWith('fe9') || seg.startsWith('fea') || seg.startsWith('feb')) return true; } return false; } def norm_port(def v) { if (v == null) return null; if (v instanceof Boolean) return null; if (v instanceof Number) { long np = ((Number)v).longValue(); return (np >= 0 && np <= 65535) ? (int)np : null; } String nt = v.toString().trim(); int nc = nt.lastIndexOf(':'); if (nc >= 0) nt = nt.substring(nc + 1).trim(); if (nt == '') return null; try { int npv = Integer.parseInt(nt); return (npv >= 0 && npv <= 65535) ? npv : null; } catch (Exception e) { return null; } } List ranges = ranges_of(params); if (ctx.event == null) ctx.event = new HashMap(); if (ctx.source == null) ctx.source = new HashMap(); if (ctx.destination == null) ctx.destination = new HashMap(); if (ctx.network == null) ctx.network = new HashMap(); if (ctx.honeypot != null) { def h = ctx.honeypot; if (h.sensor != null) ctx.event.sensor = h.sensor; else if (h.eventid != null && h.eventid.toString().startsWith('cowrie.')) ctx.event.sensor = 'cowrie'; def srcs = new ArrayList(); srcs.add(ctx.source.ip); srcs.add(h.src_ip); def d1 = null; def d2 = null; def d3 = null; if (h.data instanceof Map) { d1 = h.data.connection; d2 = h.data.parent; d3 = h.data.child; } srcs.add(d1 instanceof Map ? d1.remote_ip : null); srcs.add(d2 instanceof Map ? d2.remote_ip : null); srcs.add(d3 instanceof Map ? d3.remote_ip : null); int pick = -1; int first = -1; String peer = null; for (int si = 0; si < srcs.size(); si++) { def sv = srcs.get(si); if (sv == null) continue; String ss = sv.toString(); if (ss == '') continue; if (first < 0) first = si; if (!is_fleet(ss, params, ranges)) { pick = si; break; } if (peer == null) peer = ss; } int use = pick >= 0 ? pick : first; if (use > 0) { ctx.source.ip = srcs.get(use).toString(); if (use == 2) { def cp = norm_port(d1.local_port); if (cp != null) ctx.destination.port = cp; if (d1.transport != null) ctx.network.protocol = d1.transport; } else if (use == 3) { def pp = norm_port(d2.local_port); if (pp != null) ctx.destination.port = pp; if (d2.transport != null) ctx.network.protocol = d2.transport; } else if (use == 4) { def dp = norm_port(d3.local_port); if (dp != null) ctx.destination.port = dp; } } if (peer != null) h.fleet_peer = peer; if (pick > 0) { if (ctx.tags == null) ctx.tags = new ArrayList(); if (ctx.tags instanceof List && !ctx.tags.contains('source_ip_promoted')) ctx.tags.add('source_ip_promoted'); } if (h.dst_ip != null && h.dst_ip != '') ctx.destination.ip = h.dst_ip; def hdp = norm_port(h.dst_port); if (hdp == null) hdp = norm_port(h.port); if (hdp != null) ctx.destination.port = hdp; def hsp = norm_port(h.src_port); if (hsp != null) ctx.source.port = hsp; if (h.transport != null) { String tr = h.transport.toString().toLowerCase(); if (tr == 'tcp' || tr == 'udp') ctx.network.transport = tr; } else if (h.proto != null) { String pr = h.proto.toString().toLowerCase(); if (pr == 'tcp' || pr == 'udp') ctx.network.transport = pr; } if (ctx.network.transport == null && h.method != null && h.path != null) ctx.network.transport = 'tcp'; if (h.proto != null) ctx.network.protocol = h.proto; else if (h.protocol != null) ctx.network.protocol = h.protocol; else if (h.data_type != null) ctx.network.protocol = h.data_type; if (h.username != null) { if (ctx.user == null) ctx.user = new HashMap(); ctx.user.name = h.username; } if (h.password != null) { if (ctx.user == null) ctx.user = new HashMap(); ctx.user.password = h.password; } if (h.command != null || h.input != null) { if (ctx.process == null) ctx.process = new HashMap(); ctx.process.command_line = h.command != null ? h.command : h.input; } if (h.path != null) { if (ctx.url == null) ctx.url = new HashMap(); ctx.url.path = h.path; } else if (h.url != null) { if (ctx.url == null) ctx.url = new HashMap(); ctx.url.path = h.url; } if (h.shasum != null && (h.eventid == 'cowrie.session.file_download' || h.eventid == 'cowrie.session.file_upload')) { if (ctx.file == null) ctx.file = new HashMap(); if (ctx.file.hash == null) ctx.file.hash = new HashMap(); ctx.file.hash.sha256 = h.shasum; } if (h.held_ms != null) ctx.held_ms = h.held_ms; } if (ctx.log != null && ctx.log.file != null && ctx.log.file.path != null) { String p = ctx.log.file.path; if (ctx.event.sensor == null && p.contains('/conpot')) { int a = p.indexOf('/conpot') + 1; int b = p.indexOf('/', a); if (b > a) { ctx.event.sensor = p.substring(a, b); } else { String base = p.substring(a); ctx.event.sensor = base.endsWith('.json') ? base.substring(0, base.length() - 5) : base; } } if (ctx.event.sensor == null && p.contains('/dionaea')) { ctx.event.sensor = 'dionaea'; } if (ctx.event.sensor != null && ctx.event.sensor.toString().startsWith('conpot')) { if (ctx.ot == null) ctx.ot = new HashMap(); ctx.ot.persona = ctx.event.sensor; } } if (ctx.suricata != null && ctx.suricata.eve != null) { def s = ctx.suricata.eve; ctx.event.sensor = 'suricata'; if (s.event_type != null) ctx.event.category = s.event_type; String sip; String dip; def dport; if (s.flow != null && s.flow.src_ip != null && s.flow.dest_ip != null) { sip = s.flow.src_ip; dip = s.flow.dest_ip; dport = s.flow.dest_port; } else { sip = s.src_ip; dip = s.dest_ip; dport = s.dest_port; if (sip != null && is_ours(sip, params, ranges) && dip != null && !is_ours(dip, params, ranges)) { String tmp = sip; sip = dip; dip = tmp; dport = s.src_port; } } if (sip != null) ctx.source.ip = sip; if (dip != null) ctx.destination.ip = dip; if (dport != null) ctx.destination.port = dport; if (s.proto != null) ctx.network.transport = s.proto.toString().toLowerCase(); if (s.community_id != null && s.community_id != '') ctx.network.community_id = s.community_id; } if (ctx.portbridge != null) { def pb = ctx.portbridge; ctx.event.sensor = 'portbridge'; ctx.event.category = pb.event != null ? pb.event.toString() : 'connect'; if (pb.src_ip != null && pb.src_ip != '') ctx.source.ip = pb.src_ip; if (pb.port != null) ctx.destination.port = pb.port; if (pb.proto != null) ctx.network.transport = pb.proto; if (pb.community_id != null && pb.community_id != '') ctx.network.community_id = pb.community_id; } if (ctx.traefik != null) { def t = ctx.traefik; ctx.event.sensor = 'traefik'; ctx.event.category = 'http_request'; if (t.ClientHost != null && t.ClientHost != '') ctx.source.ip = t.ClientHost; if (t.RequestPath != null) { if (ctx.url == null) ctx.url = new HashMap(); ctx.url.path = t.RequestPath; } if (t.RequestHost != null) { if (ctx.url == null) ctx.url = new HashMap(); ctx.url.domain = t.RequestHost; } if (t.RequestMethod != null) { if (ctx.http == null) ctx.http = new HashMap(); if (ctx.http.request == null) ctx.http.request = new HashMap(); ctx.http.request.method = t.RequestMethod; } if (t.DownstreamStatus != null) { if (ctx.http == null) ctx.http = new HashMap(); if (ctx.http.response == null) ctx.http.response = new HashMap(); ctx.http.response.status_code = t.DownstreamStatus; } if (t.RequestProtocol != null) ctx.network.protocol = t.RequestProtocol; if (t['request_User-Agent'] != null) { if (ctx.user_agent == null) ctx.user_agent = new HashMap(); ctx.user_agent.original = t['request_User-Agent']; } if (t.ClientAddr != null && params.public_ip != null && params.public_ip != '' && t.entryPointName != null && params.entrypoint_ports.containsKey(t.entryPointName)) { String ca = t.ClientAddr.toString(); int ci = ca.lastIndexOf(':'); if (ci > 0) { String wip = ca.substring(0, ci); String wport = ca.substring(ci + 1); try { t.wire_src_ip = wip; t.wire_src_port = Integer.parseInt(wport); t.wire_dst_ip = params.public_ip; t.wire_dst_port = params.entrypoint_ports.get(t.entryPointName); t.wire_transport = 'tcp'; } catch (Exception e) {} } } } if (ctx.zeek != null) { def z = ctx.zeek; ctx.event.sensor = (ctx.logset != null && ctx.logset == 'zeek-proxy') ? 'zeek-proxy' : 'zeek'; if (z['id.orig_h'] != null && ctx.network.relay_ip == null) ctx.source.ip = z['id.orig_h']; if (z['id.orig_p'] != null) { if (ctx.source == null) ctx.source = new HashMap(); ctx.source.port = z['id.orig_p']; } if (z['id.resp_h'] != null) ctx.destination.ip = z['id.resp_h']; if (z['id.resp_p'] != null) ctx.destination.port = z['id.resp_p']; if (z.proto != null) ctx.network.transport = z.proto; if (z.service != null) ctx.network.protocol = z.service; if (z.community_id != null && z.community_id != '') ctx.network.community_id = z.community_id; if (z.uid != null && z.uid != '') ctx.network.session_id = z.uid; if (z.orig_ip_bytes instanceof Number) ctx.source.bytes = z.orig_ip_bytes; else if (z.orig_bytes instanceof Number) ctx.source.bytes = z.orig_bytes; if (z.resp_ip_bytes instanceof Number) ctx.destination.bytes = z.resp_ip_bytes; else if (z.resp_bytes instanceof Number) ctx.destination.bytes = z.resp_bytes; if (z.orig_pkts instanceof Number) ctx.source.packets = z.orig_pkts; if (z.resp_pkts instanceof Number) ctx.destination.packets = z.resp_pkts; if (ctx.source.bytes != null || ctx.destination.bytes != null) { long sb = ctx.source.bytes == null ? 0L : ((Number)ctx.source.bytes).longValue(); long db = ctx.destination.bytes == null ? 0L : ((Number)ctx.destination.bytes).longValue(); ctx.network.bytes = sb + db; } if (ctx.source.packets != null || ctx.destination.packets != null) { long sp = ctx.source.packets == null ? 0L : ((Number)ctx.source.packets).longValue(); long dp = ctx.destination.packets == null ? 0L : ((Number)ctx.destination.packets).longValue(); ctx.network.packets = sp + dp; } if (ctx.event.category == null && ctx.log != null && ctx.log.file != null && ctx.log.file.path != null) { String zp = ctx.log.file.path; int zs = zp.lastIndexOf('/'); String zb = zs >= 0 ? zp.substring(zs + 1) : zp; int zd = zb.indexOf('.'); if (zd > 0) zb = zb.substring(0, zd); ctx.event.category = zb; } if (ctx.network.transport == null && ctx.event.category != null && params.zeek_tcp_logs.contains(ctx.event.category)) { ctx.network.transport = 'tcp'; } } if (ctx.huginn != null) { def hg = ctx.huginn; ctx.event.sensor = 'huginn'; if (hg.kind != null) ctx.event.category = hg.kind; String hsip = hg.src_ip; String hdip = hg.dst_ip; def hsport = hg.src_port; def hdport = hg.dst_port; if (hsip != null && is_ours(hsip, params, ranges) && hdip != null && !is_ours(hdip, params, ranges)) { String tmp = hsip; hsip = hdip; hdip = tmp; def tmpp = hsport; hsport = hdport; hdport = tmpp; } if (hsip != null && hsip != '') ctx.source.ip = hsip; if (hsport != null) ctx.source.port = hsport; if (hdip != null && hdip != '') ctx.destination.ip = hdip; if (hdport != null) ctx.destination.port = hdport; if (hg.proto != null) ctx.network.transport = hg.proto; if (hg.community_id != null && hg.community_id != '') ctx.network.community_id = hg.community_id; } if (ctx.source.ip != null) { String fsip = ctx.source.ip.toString(); boolean own = false; for (String a : params.probe_ips.splitOnToken(',')) { String e = a.trim(); if (e != '' && e.equals(fsip)) own = true; } if (own && !(ctx.apiary instanceof Map && ctx.apiary.enrichment != null)) ctx._tmp_own = true; if (own || is_fleet(fsip, params, ranges)) { if (ctx.honeypot != null && ctx.honeypot.fleet_peer == null && fsip != '') ctx.honeypot.fleet_peer = fsip; if (ctx.honeypot == null && fsip != '') ctx.network.fleet_source = fsip; ctx.source.remove('ip'); } }"
      }
    },
    {"script": {"lang": "painless", "ignore_failure": true, "description": "#3478: an event of the decoy check's own sender goes to decoy-check-v1-* only when it is exactly what the check sends to that decoy. Everything else stays where it is.", "if": "ctx.containsKey('_tmp_own')", "params": {"decoys": {"cowrie": ["2222", "2223", "22", "23"], "multipot": ["1080", "2375", "5432", "5900", "6379"], "http-honeypot": ["8080"], "mailoney": ["25"], "dionaea": ["21", "9100"], "dns-honeypot": ["53"], "rdp-honeypot": ["3389"], "conpot": ["102", "161", "502", "44818"], "conpot-s7-1200": ["1102", "1502"], "conpot-s7-1500": ["2102", "2502"], "conpot-iec104": ["2404"], "conpot-guardian": ["10001"], "conpot-kamstrup": ["1025"]}, "meta": ["asset_id", "persona_id", "organization", "site_id", "sensor", "src_ip", "src_port", "dst_ip", "dst_port", "port", "proto", "protocol", "session", "uuid", "session_id", "time", "timestamp", "message", "fleet_peer", "tunnel_attribution", "tunnel_attribution_by", "wire_community_id", "wire_src_port", "canonical_attck_techniques", "canonical_severity", "canonical_fingerprint", "canonical_fingerprint_kind", "canonical_command"], "fields": {"cowrie": ["eventid", "duration_ms", "end_reason"], "multipot": ["event", "data", "command", "client"], "http-honeypot": ["method", "host", "path", "user_agent", "headers", "credential_status", "credential_present", "credential_indicator_match", "auth_outcome", "status", "category", "tarpitted", "tarpit_bytes", "tarpit_ms", "body_capture_state", "body_captured_bytes"], "mailoney": ["event", "server_name", "command", "greeting", "as_sent"], "dionaea": ["connection", "src_hostname"], "dns-honeypot": ["event", "query", "qtype", "rd", "req_bytes", "resp_bytes", "edns", "edns_schema"], "rdp-honeypot": ["event", "data", "requested_protocols"], "conpot": ["sensorid", "data", "event_type", "request", "response", "public_ip", "template", "conpot_version", "schema_version", "event_time", "session_time"], "conpot-s7-1200": ["sensorid", "data", "event_type", "request", "response", "public_ip", "template", "conpot_version", "schema_version", "event_time", "session_time"], "conpot-s7-1500": ["sensorid", "data", "event_type", "request", "response", "public_ip", "template", "conpot_version", "schema_version", "event_time", "session_time"], "conpot-iec104": ["sensorid", "data", "event_type", "request", "response", "public_ip", "template", "conpot_version", "schema_version", "event_time", "session_time"], "conpot-guardian": ["sensorid", "data", "event_type", "request", "response", "public_ip", "template", "conpot_version", "schema_version", "event_time", "session_time"], "conpot-kamstrup": ["sensorid", "data", "event_type", "request", "response", "public_ip", "template", "conpot_version", "schema_version", "event_time", "session_time"]}, "wire_ports": ["21", "22", "23", "25", "53", "102", "161", "502", "1025", "1080", "1102", "1502", "2102", "2375", "2404", "2502", "3389", "5432", "5900", "6379", "8081", "9100", "10001", "44818"], "agents": ["Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/141.0.0.0 Safari/537.36", "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15", "curl/8.12.1"], "paths": ["/", "/favicon.ico", "/robots.txt"], "get_lines": ["GET / HTTP/1.1", "GET /favicon.ico HTTP/1.1", "GET /robots.txt HTTP/1.1"], "conn_events": ["NEW_CONNECTION", "CONNECTION_LOST", "CONNECTION_CLOSED", "CONNECTION_TERMINATED"], "snmp_oids": ["1.3.6.1.2.1.1.1.0", "(1, 3, 6, 1, 2, 1, 1, 1, 0)"], "gauge_request": "b'\\x01I20100\\n'", "meter_requests": ["b'01000d'", "b'0103e9'", "b'01004a'"], "cotp_head": "b'0300001611e0000000", "cotp_tail": "00c1020100c2020102c0010a'", "rdp_data": "AwAAEw7gAAAAAAABAAgAAwAAAA=="}, "source": "boolean is(def v, String want) { return v != null && String.valueOf(v) == want; } boolean unset(def v, String want) { return v == null || String.valueOf(v) == want; } boolean digits(String s) { for (int i = 0; i < s.length(); i++) { if ('0123456789'.indexOf(s.substring(i, i + 1)) < 0) return false; } return true; } boolean empty(def v) { return v == null || (v instanceof Map && v.isEmpty()) || String.valueOf(v) == '{}'; } boolean cowrie(def h) { return is(h.eventid, 'cowrie.session.connect') || is(h.eventid, 'cowrie.session.closed'); } boolean multipot(def h, String dp, def params) { if (is(h.event, 'connect')) return h.data == null && h.command == null && h.client == null; if (is(h.event, 'handshake')) return h.command == null && h.client == null && ((dp == '5432' && is(h.data, 'SSLRequest')) || (dp == '1080' && is(h.data, 'methods offered: no-auth'))); if (is(h.event, 'http_request')) return dp == '2375' && h.data == null && h.command != null && params.get_lines.contains(String.valueOf(h.command)) && h.client != null && params.agents.contains(String.valueOf(h.client)); return false; } boolean web(def h, def params) { if (!is(h.method, 'GET') || h.path == null || !params.paths.contains(String.valueOf(h.path))) return false; if (h.user_agent == null || !params.agents.contains(String.valueOf(h.user_agent))) return false; if (!(h.headers instanceof Map)) return false; for (def e : h.headers.entrySet()) { String k = String.valueOf(e.getKey()); String v = String.valueOf(e.getValue()); if (!((k == 'Accept' && v == '*/*') || (k == 'Connection' && v == 'close') || (k == 'User-Agent' && v == String.valueOf(h.user_agent)))) return false; } String host = String.valueOf(h.host); for (int i = 0; i < host.length(); i++) { if ('0123456789abcdefABCDEF.:[]'.indexOf(host.substring(i, i + 1)) < 0) return false; } if (h.src_port == null || String.valueOf(h.src_port) == '0') return false; return is(h.credential_status, 'absent') && is(h.credential_present, 'false') && is(h.credential_indicator_match, 'false') && is(h.body_capture_state, 'complete') && is(h.body_captured_bytes, '0') && is(h.auth_outcome, 'unknown'); } boolean mail(def h) { return is(h.event, 'envelope') && is(h.command, 'mail from:<postmaster@example.org>') && unset(h.greeting, 'mail.example.org') && unset(h.as_sent, 'MAIL FROM:<postmaster@example.org>'); } boolean dionaea(def h, String dp) { if (!(h.connection instanceof Map)) return false; def c = h.connection; for (def k : c.keySet()) { if (k != 'protocol' && k != 'transport' && k != 'type') return false; } return is(c.protocol, dp == '21' ? 'ftpd' : 'printerd') && is(c.transport, 'tcp') && is(c.type, 'accept') && unset(h.src_hostname, ''); } boolean dns(def h) { return is(h.event, 'query') && is(h.query, 'www.example.com') && is(h.qtype, '1') && unset(h.edns, 'absent'); } boolean rdp(def h, def params) { return is(h.event, 'connect') && is(h.data, params.rdp_data) && unset(h.requested_protocols, 'TLS+CredSSP'); } boolean conpot(def h, String dp, def params) { def r = h.request; if (h.event_type != null && params.conn_events.contains(String.valueOf(h.event_type))) return r == null && h.response == null && empty(h.data); if (dp == '161') { if (!is(h.event_type, 'SNMPv2 Get') || !empty(h.data) || !(r instanceof Map) || r.size() != 2) return false; return r.oid != null && params.snmp_oids.contains(String.valueOf(r.oid)) && is(r.val, ''); } if (r == null) return false; String s = String.valueOf(r); if (dp == '10001') return is(h.event_type, 'AST I20100') && empty(h.data) && s == params.gauge_request; if (h.event_type != null && String.valueOf(h.event_type) != 'None') return false; if (dp == '1025') return empty(h.data) && params.meter_requests.contains(s); if (dp == '102' || dp == '1102' || dp == '2102') return empty(h.data) && s.length() == 47 && s.startsWith(params.cotp_head) && s.endsWith(params.cotp_tail); if (dp == '502' || dp == '1502' || dp == '2502') { if (s.length() != 27 || !s.startsWith(\"b'\") || !s.endsWith(\"'\")) return false; String x = s.substring(2, 26); for (int i = 0; i < 4; i++) { if ('0123456789abcdef'.indexOf(x.substring(i, i + 1)) < 0) return false; } if (x.substring(4, 12) != '00000006' || (x.substring(12, 14) != '01' && x.substring(12, 14) != '02') || x.substring(14, 16) != '03') return false; if (x.substring(16, 19) != '000' || '01234567'.indexOf(x.substring(19, 20)) < 0) return false; if (x.substring(20, 23) != '000' || '1234'.indexOf(x.substring(23, 24)) < 0) return false; def d = h.data; if (d == null) return true; if (!(d instanceof Map)) return false; for (def k : d.keySet()) { if (k != 'slave_id' && k != 'function_code') return false; } return unset(d.function_code, '3') && (unset(d.slave_id, '1') || unset(d.slave_id, '2')); } return false; } if (!ctx.containsKey('_tmp_own')) return; ctx.remove('_tmp_own'); String dp = String.valueOf(ctx.destination == null ? null : ctx.destination.port); def h = ctx.honeypot; boolean move = false; if (h == null) { String cat = String.valueOf(ctx.event.category); move = params.wire_ports.contains(dp) && ctx.network != null && ctx.network.transport == 'tcp' && ctx.user == null && ctx.file == null && (ctx.portbridge != null || ctx.huginn != null || (ctx.suricata != null && cat == 'flow') || (ctx.zeek != null && cat == 'conn')); } else if (h instanceof Map) { String sensor = String.valueOf(ctx.event.sensor); def ports = params.decoys[sensor]; if (ports != null && ports.contains(dp) && ctx.user == null && ctx.file == null) { def allowed = params.fields[sensor]; boolean known = true; for (def k : h.keySet()) { if (!params.meta.contains(k) && !allowed.contains(k)) known = false; } if (known) { if (sensor == 'cowrie') move = cowrie(h); else if (sensor == 'multipot') move = multipot(h, dp, params); else if (sensor == 'http-honeypot') move = web(h, params); else if (sensor == 'mailoney') move = mail(h); else if (sensor == 'dionaea') move = dionaea(h, dp); else if (sensor == 'dns-honeypot') move = dns(h); else if (sensor == 'rdp-honeypot') move = rdp(h, params); else move = conpot(h, dp, params); } } } if (!move) return; String ts = String.valueOf(ctx['@timestamp']); boolean dated = ts.length() >= 10 && ts.substring(4, 5) == '-' && ts.substring(7, 8) == '-' && digits(ts.substring(0, 4)) && digits(ts.substring(5, 7)); ctx._index = dated ? 'decoy-check-v1-' + ts.substring(0, 4) + '.' + ts.substring(5, 7) + '.01' : 'decoy-check-v1-undated';"}},
    {
      "script": {
        "lang": "painless",
        "ignore_failure": true,
        "description": "#3559: ECS event fields of a sensor event. event.category holds ECS categories; the sensor's own attack class (scan, secret-hunt, ...) stays in honeypot.category. event.severity is ip_enrichment's rating as a number (docs/EVENT-SEVERITY.md); an event without a rating gets none.",
        "if": "ctx.honeypot instanceof Map && ctx.event instanceof Map",
        "params": {"severity": {"low": 21, "medium": 47, "high": 73, "critical": 99}},
        "source": "def h = ctx.honeypot; List c = new ArrayList(); String kind = h.event == null ? '' : h.event.toString(); String id = h.eventid == null ? '' : h.eventid.toString(); if (h.method != null || h.path != null || h.category != null) c.add('web'); if (id.startsWith('cowrie.login.') || kind == 'login' || kind == 'auth_attempt') c.add('authentication'); if (id.startsWith('cowrie.command.') || kind == 'command') c.add('process'); if (h.canonical_shasum != null) c.add('file'); if (c.isEmpty()) c.add('network'); ctx.event.category = c; ctx.event.kind = 'event'; def n = params.severity.get(h.canonical_severity); if (n != null) ctx.event.severity = n;"
      }
    },
    {
      "script": {
        "lang": "painless",
        "ignore_failure": true,
        "description": "#1970: promote each sensor's correlation fingerprint into one typed (fingerprint.kind, fingerprint.value) envelope pair. Honeypot documents mirror dashboard-side pivots_from_source (backend-service/src/events.rs)'s exact precedence: honeypot.canonical_fingerprint first (carrying its canonical_fingerprint_kind, falling back to kind 'fingerprint' when the worker wrote one without the other), then hassh -> HASSH, fingerprint -> SSH pubkey, client -> client banner, user_agent -> User-Agent -- so a pre-promotion document classifies identically read-time vs ingest-side. Suricata TLS promotes ja4 over ja3.hash (same precedence charts.rs' TLS-fingerprint chart reads), JA3 falls back to the ja3.hash md5 rather than the ja3 string blob; suricata.eve.http.http_user_agent keeps the User-Agent kind alive on IDS HTTP records. portbridge.os becomes kind 'p0f OS'. Stripped or empty source values write NOTHING (no empty-string pollution) exactly like classify()'s absent-property degrade, and one document carries at most one fingerprint kind -- the same collapse semantics every consumer already assumed. Field shapes verified live before writing this (#1295/#1611 rule): honeypot.hassh is a bare md5 hex string, suricata.eve.tls.ja3 an OBJECT {string, hash}, ja4 a plain keyword-length string, portbridge.os a plain p0f label.",
        "source": "void put_fingerprint(def c, def k, def v) { if (c == null || k == null || v == null) { return; } String kd = k.toString(); String val = v.toString(); if (kd == '' || val == '') { return; } if (c.fingerprint == null) { c.fingerprint = new HashMap(); } c.fingerprint.kind = kd; c.fingerprint.value = val; } if (ctx.honeypot != null) { def h = ctx.honeypot; if (h.canonical_fingerprint != null && h.canonical_fingerprint.toString() != '') { if (h.canonical_fingerprint_kind != null && h.canonical_fingerprint_kind.toString() != '') { put_fingerprint(ctx, h.canonical_fingerprint_kind, h.canonical_fingerprint); } else { put_fingerprint(ctx, 'fingerprint', h.canonical_fingerprint); } } else if (h.hassh != null && h.hassh.toString() != '') { put_fingerprint(ctx, 'HASSH', h.hassh); } else if (h.fingerprint != null && h.fingerprint.toString() != '') { put_fingerprint(ctx, 'SSH pubkey', h.fingerprint); } else if (h.client != null && h.client.toString() != '') { put_fingerprint(ctx, 'client banner', h.client); } else if (h.user_agent != null && h.user_agent.toString() != '') { put_fingerprint(ctx, 'User-Agent', h.user_agent); } } if (ctx.suricata != null && ctx.suricata.eve != null) { def s = ctx.suricata.eve; if (s.tls != null) { if (s.tls.ja4 != null && s.tls.ja4.toString() != '') { put_fingerprint(ctx, 'JA4', s.tls.ja4); } else if (s.tls.ja3 != null && s.tls.ja3.hash != null && s.tls.ja3.hash.toString() != '') { put_fingerprint(ctx, 'JA3', s.tls.ja3.hash); } } else if (s.http != null && s.http.http_user_agent != null && s.http.http_user_agent.toString() != '') { put_fingerprint(ctx, 'User-Agent', s.http.http_user_agent); } } if (ctx.portbridge != null) { def pb = ctx.portbridge; if (pb.os != null && pb.os.toString() != '') { put_fingerprint(ctx, 'p0f OS', pb.os); } }"
      }
    },
    {
      "community_id": {
        "description": "#1765: Traefik's join key must describe the WIRE, not the logical client. source.ip is ClientHost -- the client Traefik resolved after applying forwardedHeaders trust -- which is the right attacker identity but is NOT what a passive sniffer saw when the request came through a proxy. The wire tuple built above uses ClientAddr (the address the connection was actually accepted from) against the VPS's own address and the entrypoint's port, so a Traefik request and huginn-sidecar's tls_client observation for the same TLS connection land on the same key. Runs before the generic processor below, which would otherwise fill this field from source.ip and produce a key matching nothing whenever the two differ -- exactly the Cloudflare case.",
        "source_ip": "traefik.wire_src_ip",
        "source_port": "traefik.wire_src_port",
        "destination_ip": "traefik.wire_dst_ip",
        "destination_port": "traefik.wire_dst_port",
        "transport": "traefik.wire_transport",
        "ignore_missing": true,
        "ignore_failure": true,
        "if": "ctx.traefik != null && ctx.traefik.wire_src_ip != null"
      }
    },
    {
      "script": {
        "lang": "painless",
        "ignore_failure": true,
        "description": "#4075: a sensor behind portbridge sees the tunnel, not the wire, so its own ports describe nothing a sniffer saw. backend-worker-enrichment (ip_enrichment) joins each line to portbridge's connect record and copies that record's community_id (attacker address and port to the public address and port, the flow Suricata, Zeek, huginn and Arkime saw) into honeypot.wire_community_id. That is the event's flow key; the generic processor below would otherwise compute nothing (no transport) or a tunnel-side key that matches no other family.",
        "source": "if (ctx.honeypot instanceof Map) { def w = ctx.honeypot.wire_community_id; if (w != null && w.toString().startsWith('1:')) { if (ctx.network == null) { ctx.network = new HashMap(); } ctx.network.community_id = w.toString(); } }"
      }
    },
    {
      "community_id": {
        "description": "#1742: derive network.community_id for any record that has a 5-tuple but no key of its own -- Zeek's ~20 protocol logs (ssl, ssh, http, the ICSNPP ones) carry uid but only conn.log carries community_id, so without this a fingerprint in ssl.log needs two hops (session_id -> conn -> community_id) to reach Suricata, portbridge or huginn. Elasticsearch computes the same v1 hash natively, so this needs no Zeek scripting and cannot drift from the Go and Rust implementations. Seed 0 to match suricata.yaml. Runs after the script processor above, which is what populates source/destination/network.transport from the raw namespaces.",
        "ignore_missing": true,
        "ignore_failure": true,
        "if": "ctx.network == null || ctx.network.community_id == null"
      }
    },
    {
      "community_id": {
        "description": "The same key for a record of one of our own hosts, whose address moved to network.fleet_source.",
        "source_ip": "network.fleet_source",
        "ignore_missing": true,
        "ignore_failure": true,
        "if": "ctx.network != null && ctx.network.fleet_source != null && ctx.network.community_id == null"
      }
    },
    {
      "script": {
        "lang": "painless",
        "description": "#4656: port 11211 does not speak HTTP. Suricata reads a request there as HTTP/0.9 all the same, and what was asked for becomes url and filename. As with the messages on port 514, that text does not belong in the open records, so it is dropped here and the rest of the record stays. destination.port is our side's port whichever way the record ran (first script above), so a client that sends FROM 11211 to another port changes nothing.",
        "if": "ctx.suricata != null && ctx.suricata.eve instanceof Map && ctx.destination != null && ctx.destination.port != null && ctx.destination.port.toString() == '11211'",
        "source": "def s = ctx.suricata.eve; if (s.http instanceof Map) { s.http.remove('url'); } if (s.fileinfo instanceof Map) { s.fileinfo.remove('filename'); } if (s.files instanceof List) { for (def f : s.files) { if (f instanceof Map) { f.remove('filename'); } } }"
      }
    },
    {
      "remove": {
        "description": "#4273: a Suricata document's geo/ASN objects describe exactly the addresses in source.ip / destination.ip after the first script processor's direction swap, so anything already on the document (a re-run over documents indexed by the old pipeline, which keyed these on the raw suricata.eve.src_ip / dest_ip and so kept the fleet address's geo on a swapped flow) is dropped first. A geoip lookup that finds nothing (a private or dropped fleet address) writes nothing and would otherwise leave the stale object in place.",
        "field": ["source.geo", "source.as", "destination.geo"],
        "if": "ctx.suricata != null",
        "ignore_missing": true,
        "ignore_failure": true
      }
    },
    {
      "geoip": {
        "description": "#4273: keyed on destination.ip after the swap (it used to read suricata.eve.dest_ip, which is the fleet address on a swapped flow, so the remote's country was never resolved).",
        "field": "destination.ip",
        "if": "ctx.suricata != null",
        "target_field": "destination.geo",
        "database_file": "GeoLite2-City.mmdb",
        "ignore_missing": true,
        "ignore_failure": true
      }
    },
    {
      "geoip": {
        "description": "#3560: keyed on the promoted source.ip (not honeypot.src_ip), so an attacker address promoted out of dionaea's nested remote_ip is geolocated too. #4273: Suricata documents use the same keying, on the source.ip left after the direction swap (it used to read the raw suricata.eve.src_ip, the fleet address on a swapped flow). Must stay after the first script processor, which does the promotion. #4541: zeek, huginn and traefik documents are keyed the same way, so a source only they saw has a country and an ASN too.",
        "field": "source.ip",
        "if": "ctx.honeypot != null || ctx.suricata != null || ctx.zeek != null || ctx.huginn != null || ctx.traefik != null",
        "target_field": "source.geo",
        "database_file": "GeoLite2-City.mmdb",
        "ignore_missing": true,
        "ignore_failure": true
      }
    },
    {
      "geoip": {
        "field": "source.ip",
        "if": "ctx.honeypot != null || ctx.suricata != null || ctx.zeek != null || ctx.huginn != null || ctx.traefik != null",
        "target_field": "source.as",
        "database_file": "GeoLite2-ASN.mmdb",
        "properties": ["asn", "organization_name"],
        "ignore_missing": true,
        "ignore_failure": true
      }
    },
    {
      "geoip": {
        "field": "portbridge.src_ip",
        "target_field": "source.geo",
        "database_file": "GeoLite2-City.mmdb",
        "ignore_missing": true,
        "ignore_failure": true
      }
    },
    {
      "geoip": {
        "field": "portbridge.src_ip",
        "target_field": "source.as",
        "database_file": "GeoLite2-ASN.mmdb",
        "properties": ["asn", "organization_name"],
        "ignore_missing": true,
        "ignore_failure": true
      }
    },
    {
      "script": {
        "lang": "painless",
        "ignore_failure": true,
        "description": "#354: dionaea's captured-payload hash only exists inside dionaea_incident.json's raw message text -- that input is deliberately kept unparsed by filebeat (different incident origins reuse the same data keys with incompatible value types, and dynamically expanding them caused Elasticsearch mapping rejections; see filebeat.yml's dionaea-incidents-raw-v1 comment). Rather than parsing the whole heterogeneous document, this pulls out only a hash-shaped value by plain string scanning (no Painless regex, which is disabled by default) -- sha256/sha256hash preferred (64 hex chars), md5hash/md5 as the fallback dionaea actually emits today (32 hex chars). A trailing closing-quote check guards against matching a decoy substring or a truncated value.",
        "source": "if (ctx.message != null) { String msg = ctx.message; String key = null; int hashLen = 0; boolean isMd5 = false; if (msg.indexOf('\"sha256\"') >= 0) { key = '\"sha256\"'; hashLen = 64; } else if (msg.indexOf('\"sha256hash\"') >= 0) { key = '\"sha256hash\"'; hashLen = 64; } else if (msg.indexOf('\"md5hash\"') >= 0) { key = '\"md5hash\"'; hashLen = 32; isMd5 = true; } else if (msg.indexOf('\"md5\"') >= 0) { key = '\"md5\"'; hashLen = 32; isMd5 = true; } if (key != null) { int i = msg.indexOf(key) + key.length(); while (i < msg.length() && (msg.charAt(i) == (char)' ' || msg.charAt(i) == (char)':')) { i++; } if (i < msg.length() && msg.charAt(i) == (char)'\"') { i++; if (i + hashLen <= msg.length()) { String candidate = msg.substring(i, i + hashLen); boolean valid = true; for (int j = 0; j < candidate.length(); j++) { char c = candidate.charAt(j); if (!((c >= (char)'0' && c <= (char)'9') || (c >= (char)'a' && c <= (char)'f') || (c >= (char)'A' && c <= (char)'F'))) { valid = false; break; } } if (valid && i + hashLen < msg.length() && msg.charAt(i + hashLen) == (char)'\"') { if (ctx.file == null) ctx.file = new HashMap(); if (ctx.file.hash == null) ctx.file.hash = new HashMap(); if (isMd5) { ctx.file.hash.md5 = candidate.toLowerCase(); } else { ctx.file.hash.sha256 = candidate.toLowerCase(); } } } } } }"
      }
    },
    {
      "script": {
        "lang": "painless",
        "ignore_failure": true,
        "source": "if (ctx.source != null && ctx.source.as != null && ctx.source.as.organization_name != null) { String o = ctx.source.as.organization_name.toLowerCase(); String t = 'network'; if (o.contains('censys') || o.contains('shadowserver') || o.contains('binaryedge') || o.contains('securitytrails') || o.contains('shodan')) t = 'scanner'; else if (o.contains('amazon') || o.contains('google cloud') || o.contains('microsoft') || o.contains('azure') || o.contains('digitalocean') || o.contains('oracle cloud') || o.contains('linode') || o.contains('vultr') || o.contains('cloudflare')) t = 'cloud'; else if (o.contains('hosting') || o.contains('server') || o.contains('datacenter') || o.contains('hetzner') || o.contains('ovh') || o.contains('leaseweb')) t = 'hosting'; ctx.source.as.type = t; }"
      }
    },
    {
      "script": {
        "lang": "painless",
        "ignore_failure": true,
        "description": "#238/#416: flags JNDI/Log4Shell injection attempts across every sensor's captured free-text fields (concatenates every string value under honeypot.*, so this covers path/body/user_agent/headers/command/etc. uniformly without hardcoding field names per sensor -- automatically covers future sensors too). Deobfuscates Log4j lookup-based evasion first (nested lookup tricks like lower:j + ndi splitting the word jndi across sub-expressions, which a naive substring check for the literal jndi prefix would miss) -- ported from Log4Pot's deobfuscator.py (detection only, not its payloader.py, which actively downloads the attacker's LDAP/RMI callback payload; that outbound fetch is a distinct, larger decision out of scope here). depth is a hard recursion cap (25) and blob length is capped at 8192 chars -- both defend against a crafted pathological input causing runaway recursion/allocation on the ingest node, which the original Python implementation does not bound.",
        "source": "String deobfuscate(String expr, int depth) { if (depth > 25) { return expr; } if (expr.startsWith('${')) { int posEnd = expr.indexOf('}'); if (posEnd == -1) { return expr; } int posLookup = expr.indexOf('${', 2); if (posLookup != -1 && posLookup < posEnd) { return deobfuscate(expr.substring(0, posLookup) + deobfuscate(expr.substring(posLookup, posEnd + 1), depth + 1) + deobfuscate(expr.substring(posEnd + 1), depth + 1), depth + 1); } int posColon = expr.indexOf(':'); if (posColon == -1) { return expr; } String lookupType = expr.substring(2, posColon).toLowerCase(); int posValue = -1; int posValueRaw = expr.indexOf(':-'); if (posValueRaw != -1) { posValue = posValueRaw + 2; } if (lookupType.equals('jndi')) { return '${jndi' + expr.substring(6); } if (lookupType.equals('lower')) { return expr.substring(posColon + 1, posEnd).toLowerCase() + deobfuscate(expr.substring(posEnd + 1), depth + 1); } if (lookupType.equals('upper')) { return expr.substring(posColon + 1, posEnd).toUpperCase() + deobfuscate(expr.substring(posEnd + 1), depth + 1); } if (posValue != -1 && posValue < posEnd) { return expr.substring(posValue, posEnd) + deobfuscate(expr.substring(posEnd + 1), depth + 1); } return expr.substring(posColon + 1, posEnd) + deobfuscate(expr.substring(posEnd + 1), depth + 1); } int posExpr = expr.indexOf('${'); if (posExpr == -1) { return expr; } return expr.substring(0, posExpr) + deobfuscate(expr.substring(posExpr), depth + 1); } if (ctx.honeypot != null) { StringBuilder sb = new StringBuilder(); for (def v : ctx.honeypot.values()) { if (v instanceof String) { sb.append((String) v).append(' '); } } String blob = sb.toString(); if (blob.length() > 0 && blob.length() < 8192 && blob.indexOf('${') >= 0) { String result = deobfuscate(blob, 0); if (result.toLowerCase().indexOf('${jndi:') >= 0) { if (ctx.event == null) { ctx.event = new HashMap(); } ctx.event.log4shell = true; } } }"
      }
    },
    {
      "pipeline": {
        "description": "#3911/#5128: real copies of single zeek.* fields, see apiary-zeek-fields above.",
        "name": "apiary-zeek-fields",
        "ignore_failure": true
      }
    },
    {
      "script": {
        "lang": "painless",
        "ignore_failure": true,
        "description": "#4075: session.id, the session key every telemetry family shares. A flow is network.community_id (the same hash Suricata, Zeek, huginn, portbridge, Traefik and Arkime compute), but a community_id alone is not a session: a scanner with a fixed source port reuses one tuple for days (318 portbridge connects on one key in a week, measured 2026-12-04). The key is therefore the flow on one UTC day: 'f' + 24 hex of SHA-256(community_id|yyyy-MM-dd of @timestamp), computed identically by every family with nothing but its own document. A document without a flow key falls back to the sensor's own session id (honeypot.session, honeypot.session_id), so no session a sensor names is lost; the sensor id also stays where it was, and the session page expands a sensor id to its flow keys. apiary.enrichment.schema marks the pipeline version a document went through (the backfill's progress marker).",
        "params": {"schema": 1},
        "source": "String cid = null; if (ctx.network instanceof Map && ctx.network.community_id != null) { cid = ctx.network.community_id.toString(); } String day = null; def ts = ctx['@timestamp']; if (ts != null) { String s = ts.toString(); if (s.length() >= 10 && s.charAt(4) == (char) '-' && s.charAt(7) == (char) '-') { day = s.substring(0, 10); } } if (ctx.session instanceof Map) { ctx.session.remove('id'); } String sid = null; if (cid != null && cid.startsWith('1:') && day != null) { sid = 'f' + (cid + '|' + day).sha256().substring(0, 24); } else if (ctx.honeypot instanceof Map) { def n = ctx.honeypot.session; if (n == null || n.toString() == '') { n = ctx.honeypot.session_id; } if (n != null && n.toString() != '') { sid = n.toString(); } } if (sid != null) { if (ctx.session == null) { ctx.session = new HashMap(); } ctx.session.id = sid; } else if (ctx.session instanceof Map && ctx.session.isEmpty()) { ctx.remove('session'); } if (ctx.apiary == null) { ctx.apiary = new HashMap(); } if (ctx.apiary.enrichment == null) { ctx.apiary.enrichment = new HashMap(); } if (ctx.apiary.enrichment.schema == null) { ctx.apiary.enrichment.reputation_judged = new ArrayList(); } ctx.apiary.enrichment.schema = params.schema;"
      }
    },
    {
      "pipeline": {
        "description": "#4076: validated CVE / ATT&CK ids, see apiary-threat-enrich above.",
        "name": "apiary-threat-enrich",
        "ignore_failure": true
      }
    },
    {
      "pipeline": {
        "description": "#4339 feeds-2: upstream feed matches and lookup verdicts, see apiary-reputation-enrich above.",
        "name": "apiary-reputation-enrich",
        "ignore_failure": true
      }
    }
  ]
}
JSON
)"
curl -fsS -X PUT "$es_url/_ingest/pipeline/geoip-honeypot" \
  -H 'Content-Type: application/json' \
  --data-binary "$(printf '%s' "$geoip_pipeline_body" |
    sed "s#__ES_PROBE_IPS__#$es_probe_ips#" |
    sed "s#__ES_HOME_NET_JSON__#$es_home_net_json#" |
    sed "s#__ES_PUBLIC_IP__#$es_public_ip#")" >/dev/null

echo

# Sensor formats are intentionally heterogeneous. Mapping the complete source
# object as `flattened` keeps every key/value searchable without allowing one
# sensor's value type to reject another sensor's event.
#
# ignore_above:32000 on the flattened `honeypot` field below (#1295/#1296):
# this template's own comment used to claim honeypot-v2-*'s per-sensor
# values were "short... never hit this" limit, unlike the analysis-results
# indices further down (which got ignore_above back on 2026-08-02, see that
# block's own comment). Found live (#1295) that claim is false: a real
# MSSQL CLR-assembly RCE attempt (CREATE ASSEMBLY ... FROM 0x<hex-encoded
# PE>) landed a multi-hundred-KB command string in honeypot.command, which
# Elasticsearch's flattened type rejected outright -- not just that one
# leaf, the *entire document* -- since flattened stores each leaf as a
# single Lucene keyword term (32766-byte hard limit) with no ignore_above
# set. Confirmed live: 66/66 documents in dead-letter-honeypot as of #1295
# trace to exactly this failure mode, 33 of them this field. ignore_above
# makes ES skip *indexing* (not storing) an overlong leaf instead -- still
# present and returned in _source/the document view, just not
# term-searchable past 32000 bytes -- so the document is never lost again.
#
# #1611 workstream F: user.password and top-level held_ms are new typed
# copies the geoip-honeypot pipeline above now writes alongside the
# existing user.name/process.command_line/url.path copies -- same "flattened
# leaf has no stats/range/wildcard support" problem, same fix (copy at
# ingest into a real typed field rather than migrate the flattened blob
# itself). held_ms backs a genuine ES range aggregation on the endlessh
# chart (charts.rs); user.password backs future prefix/wildcard credential
# hunting the way user.name already does. Only applies going forward --
# the pipeline can't rewrite documents already indexed, and the datastream
# rolls daily, so coverage is effectively immediate for new data.
# #1970: honeypot-v2-* gains the same typed fingerprint pair every other raw
# family maps below -- at ingest one document's correlation identity lands as
# top-level fingerprint.kind/fingerprint.value keywords (the promotion script
# in geoip-honeypot above mirrors events.rs pivots_from_source's precedence),
# so terms aggs stop depending on either a flattened leaf (honeypot.* has no
# stats/cardinality niceties) or the dashboard process running at all.
# ignore_above matches traefik-access' user_agent.original convention: a
# User-Agent value past 1024 bytes is attack junk, not an identity, and would
# otherwise be a rejected-document term-limit hazard (the #1295 failure mode).
curl -fsS -X PUT "$es_url/_index_template/honeypot-events-v2" \
  -H 'Content-Type: application/json' \
  --data-binary @- <<'JSON'
{
  "index_patterns": ["honeypot-v2-*"],
  "composed_of": ["apiary-correlation-v1"],
  "priority": 500,
  "data_stream": {},
  "template": {
    "settings": {
      "index.default_pipeline": "geoip-honeypot",
      "index.lifecycle.name": "honeypot-30d",
      "index.number_of_replicas": 0,
      "index.mapping.total_fields.limit": 2000,
      "index.mapping.ignore_malformed": true,
      "index.refresh_interval": "5s"
    },
    "mappings": {
      "properties": {
        "honeypot": { "type": "flattened", "ignore_above": 32000 },
        "sensor": { "type": "keyword" },
        "event_format": { "type": "keyword" },
        "logset": { "type": "keyword" },
        "event": { "properties": { "sensor": { "type": "keyword" }, "category": { "type": "keyword" }, "kind": { "type": "keyword" }, "severity": { "type": "long" } } },
        "source": { "properties": {
          "ip": { "type": "ip", "ignore_malformed": true },
          "geo": { "properties": { "location": { "type": "geo_point" }, "country_iso_code": { "type": "keyword" }, "city_name": { "type": "keyword" } } },
          "as": { "properties": { "asn": { "type": "long" }, "organization_name": { "type": "keyword" }, "type": { "type": "keyword" } } }
        } },
        "destination": { "properties": { "ip": { "type": "ip", "ignore_malformed": true }, "port": { "type": "integer", "ignore_malformed": true } } },
        "network": { "properties": { "transport": { "type": "keyword" }, "protocol": { "type": "keyword" }, "community_id": { "type": "keyword" } } },
        "fingerprint": { "properties": { "kind": { "type": "keyword" }, "value": { "type": "keyword", "ignore_above": 1024 } } },
        "user": { "properties": { "name": { "type": "keyword" }, "password": { "type": "keyword" } } },
        "process": { "properties": { "command_line": { "type": "wildcard" } } },
        "url": { "properties": { "path": { "type": "wildcard" } } },
        "file": { "properties": { "hash": { "properties": { "sha256": { "type": "keyword" }, "md5": { "type": "keyword" } } } } },
        "ot": { "properties": { "persona": { "type": "keyword" }, "protocol": { "type": "keyword" } } },
        "held_ms": { "type": "long", "ignore_malformed": true }
      }
    }
  }
}
JSON

# Suricata's protocol-specific daily indices can be high volume. Keep their
# mappings permissive but bounded, and retain seven days of raw IDS telemetry.
#
# #1970: JA3 (the ja3.hash md5, not the string blob) / JA4 from suricata.eve.tls.*
# and the HTTP User-Agent from suricata.eve.http.* are promoted to the typed
# fingerprint.kind/value pair at ingest (geoip-honeypot processor above) --
# today charts.rs reaches ja4 only through the accidental dynamic
# text+.keyword mapping (`suricata.eve.tls.ja4.keyword`), which no template ever
# declared. Same pair the honeypot and portbridge templates map, so one terms
# agg correlates fingerprints across all three raw families.
# #4336: two templates share these mappings. suricata-events is for the types
# that get one index a month (kept 30-60 days, like zeek-60d); suricata-daily
# wins for the three types that keep one a day.
curl -fsS -X PUT "$es_url/_component_template/suricata-mappings" \
  -H 'Content-Type: application/json' \
  --data-binary @- <<'JSON'
{
  "template": {
    "settings": {
      "index.default_pipeline": "geoip-honeypot",
      "index.number_of_replicas": 0,
      "index.mapping.total_fields.limit": 5000,
      "index.mapping.ignore_malformed": true,
      "index.refresh_interval": "10s"
    },
    "mappings": { "properties": {
      "event": { "properties": { "sensor": { "type": "keyword" }, "category": { "type": "keyword" } } },
      "source": { "properties": {
        "ip": { "type": "ip", "ignore_malformed": true },
        "geo": { "properties": { "location": { "type": "geo_point" }, "country_iso_code": { "type": "keyword" }, "city_name": { "type": "keyword" } } },
        "as": { "properties": { "asn": { "type": "long" }, "organization_name": { "type": "keyword" }, "type": { "type": "keyword" } } }
      } },
      "destination": { "properties": {
        "ip": { "type": "ip", "ignore_malformed": true },
        "port": { "type": "integer", "ignore_malformed": true },
        "geo": { "properties": { "location": { "type": "geo_point" }, "country_iso_code": { "type": "keyword" }, "city_name": { "type": "keyword" } } }
      } },
      "network": { "properties": { "transport": { "type": "keyword" }, "protocol": { "type": "keyword" }, "community_id": { "type": "keyword" } } },
      "fingerprint": { "properties": { "kind": { "type": "keyword" }, "value": { "type": "keyword", "ignore_above": 1024 } } },
      "suricata": { "properties": { "eve": { "properties": { "alert": { "properties": {
        "signature": { "type": "text", "fields": { "keyword": { "type": "keyword", "ignore_above": 256 } } },
        "category": { "type": "text", "fields": { "keyword": { "type": "keyword", "ignore_above": 256 } } }
      } } } } } }
    } }
  }
}
JSON

# #3478: the decoy check's events. Only what the watch asks about is mapped.
curl -fsS -X PUT "$es_url/_index_template/decoy-check-events" \
  -H 'Content-Type: application/json' \
  --data-binary '{"index_patterns":["decoy-check-v1-*"],"priority":400,"template":{"settings":{"index.number_of_shards":1,"index.number_of_replicas":0,"index.lifecycle.name":"suricata-7d"},"mappings":{"dynamic":false,"properties":{"@timestamp":{"type":"date"},"event":{"properties":{"sensor":{"type":"keyword"}}},"destination":{"properties":{"port":{"type":"long"}}}}}}}}' >/dev/null

curl -fsS -X PUT "$es_url/_index_template/suricata-events" \
  -H 'Content-Type: application/json' \
  --data-binary '{"index_patterns":["suricata-*"],"composed_of":["apiary-correlation-v1","suricata-mappings"],"priority":400,"template":{"settings":{"index.lifecycle.name":"suricata-60d"}}}' >/dev/null

curl -fsS -X PUT "$es_url/_index_template/suricata-daily" \
  -H 'Content-Type: application/json' \
  --data-binary '{"index_patterns":["suricata-v2-alert-*","suricata-v2-dns-*","suricata-v2-tls-*"],"composed_of":["apiary-correlation-v1","suricata-mappings"],"priority":410,"template":{"settings":{"index.lifecycle.name":"suricata-7d"}}}' >/dev/null

# #3918: the alert signature and category were never declared, so every
# suricata-v2-alert index got Elasticsearch's dynamic default for a string: text
# with a `.keyword` sub-field. That is what the dashboard's readers rely on
# (facets, events, search, reports, entity details all use
# `suricata.eve.alert.signature.keyword`); only the IP profile aggregated on the
# bare field, which is not aggregatable, and every alert shard failed under it.
# The mapping is pinned here exactly as the default gave it, so it can no
# longer drift unnoticed (a keyword-only mapping would drop `.keyword` from new
# indices and blind six readers; a test in investigate_partial_tests.rs holds
# this declaration). Existing indices are unchanged: the template applies to
# indices created after it.

# #166: destination.geo.location was previously left to dynamic mapping here
# (unlike source.geo.location just above), so it came in as a plain
# {lat,lon} float object instead of geo_point on every live suricata-*
# index -- destination-side geo queries/map visualizations silently
# couldn't use it. A separate, untracked template ('suricata-field-limit',
# lower priority, never applied) had the correct destination.geo.location
# mapping and nothing else useful; folded that fix in here instead of
# keeping two templates for one setting. Existing indices keep their old
# dynamic mapping until suricata-7d ILM rolls them off; only new indices
# pick this up.

# #354: portbridge tunnel-connection records (real attacker IP, honeypot
# port, p0f OS guess), shipped to ES for the first time -- previously
# local-disk-only (dashboard/classify.go's buildViaMap). The geoip-honeypot
# pipeline's normalization script promotes portbridge.src_ip into the same
# source.ip / event.sensor ECS envelope honeypot-v2-* and suricata-* use, so
# a single query across honeypot-v2-*,suricata-*,portbridge-v2-* for one
# source.ip returns every correlated record for that IP in one pass -- no
# per-index-family join needed. Plain daily indices like suricata-events
# (not a data stream like honeypot-events-v2): portbridge's volume doesn't
# need rollover, and this keeps the simpler index-per-day model.
#
# #1970: the p0f OS guess is promoted at ingest into the typed fingerprint
# pair (kind 'p0f OS') -- fusion.rs' attacker-fusion table reads it from the
# flattened portbridge.* blob today, invisible to anything that does not
# re-parse per-sensor shapes. Same mapping block the honeypot and suricata
# templates carry.
curl -fsS -X PUT "$es_url/_index_template/portbridge-events" \
  -H 'Content-Type: application/json' \
  --data-binary @- <<'JSON'
{
  "index_patterns": ["portbridge-v2-*"],
  "composed_of": ["apiary-correlation-v1"],
  "priority": 470,
  "template": {
    "settings": {
      "index.default_pipeline": "geoip-honeypot",
      "index.lifecycle.name": "portbridge-30d",
      "index.number_of_replicas": 0,
      "index.mapping.total_fields.limit": 200,
      "index.mapping.ignore_malformed": true,
      "index.refresh_interval": "5s"
    },
    "mappings": {
      "properties": {
        "portbridge": { "type": "flattened" },
        "event": { "properties": { "sensor": { "type": "keyword" }, "category": { "type": "keyword" } } },
        "source": { "properties": {
          "ip": { "type": "ip", "ignore_malformed": true },
          "geo": { "properties": { "location": { "type": "geo_point" }, "country_iso_code": { "type": "keyword" }, "city_name": { "type": "keyword" } } },
          "as": { "properties": { "asn": { "type": "long" }, "organization_name": { "type": "keyword" }, "type": { "type": "keyword" } } }
        } },
        "destination": { "properties": { "port": { "type": "integer", "ignore_malformed": true } } },
        "network": { "properties": { "transport": { "type": "keyword" }, "community_id": { "type": "keyword" } } },
        "fingerprint": { "properties": { "kind": { "type": "keyword" }, "value": { "type": "keyword", "ignore_above": 1024 } } }
      }
    }
  }
}
JSON

# #1742/S5: Zeek and huginn-sidecar records. Both are kept -- they are not
# alternatives. Measured on the same web traffic, Zeek logged 4 ssl.log
# records where the sidecar produced 29 tls_client ones, because Zeek needs a
# completed handshake and stream reassembly while huginn-net fingerprints the
# ClientHello packet on its own. On scan traffic that never completes a
# handshake the packet-oriented view sees more; on traffic that does complete,
# Zeek carries far more per record. Neither is a superset, so both ship.
#
# Joining: network.community_id is the key across every sensor. Zeek writes it
# only on conn.log, so the community_id ingest processor below derives it for
# the protocol logs from the 5-tuple they already carry -- Elasticsearch
# computes the same v1 hash natively, which also means it cannot drift from
# the Go and Rust implementations. Verified against real data: four ssl.log
# records resolve to exactly the community_id Zeek computed for their own conn
# record.
#
# network.session_id (Zeek's uid) is still promoted and still useful -- it is
# what ties a file, a certificate or an ICS transaction back to its specific
# connection record, which community_id alone cannot do when one flow carries
# several.
#
# #3911: zeek_kw.* holds real keyword copies of the zeek sub-fields the
# dashboard aggregates on (JA4T/JA4L/JA4LS on conn, the ICS function fields).
# `zeek` itself stays flattened, and a terms aggregation on one of its keys
# rebuilds the global ordinals of every key of every document after each
# refresh of the hot index. The apiary-zeek-fields pipeline fills zeek_kw only in
# indices created after this mapping (see its params.from), so existing
# indices are left exactly as they are; backend-service/src/charts.rs reads
# documents without zeek_kw.schema through the flattened field instead. The
# fields that the Sigma rules search come from apiary-zeek-fields-v1 (#5128).
#
# zeek-v1-* retention deliberately matches the pcap window rather than
# Suricata's shorter one. Zeek is the highest-volume producer here, but an
# investigation that has the packets and not the metadata -- or the reverse --
# is worse off than one missing both, because it can see that something
# happened and not what. Zeek metadata runs roughly 1-2 GB/day against pcap's
# ~13.8, so matching the window is cheap relative to what it protects.
curl -fsS -X PUT "$es_url/_index_template/zeek-events" \
  -H 'Content-Type: application/json' \
  --data-binary @- <<'JSON'
{
  "index_patterns": [
    "zeek-v1-*",
    "zeek-proxy-v1-*"
  ],
  "composed_of": ["apiary-correlation-v1", "apiary-zeek-fields-v1"],
  "priority": 470,
  "template": {
    "settings": {
      "index.default_pipeline": "geoip-honeypot",
      "index.lifecycle.name": "zeek-60d",
      "index.number_of_replicas": 0,
      "index.mapping.total_fields.limit": 500,
      "index.mapping.ignore_malformed": true,
      "index.refresh_interval": "5s"
    },
    "mappings": {
      "properties": {
        "zeek": {
          "type": "flattened",
          "ignore_above": 32000
        },
        "zeek_kw": {
          "properties": {
            "schema": { "type": "byte" },
            "ja4t": { "type": "keyword", "ignore_above": 1024 },
            "ja4l": { "type": "keyword", "ignore_above": 1024 },
            "ja4ls": { "type": "keyword", "ignore_above": 1024 },
            "func": { "type": "keyword", "ignore_above": 1024 },
            "function_name": { "type": "keyword", "ignore_above": 1024 },
            "fc_request": { "type": "keyword", "ignore_above": 1024 },
            "type_id": { "type": "keyword", "ignore_above": 1024 }
          }
        },
        "event": {
          "properties": {
            "sensor": {
              "type": "keyword"
            },
            "category": {
              "type": "keyword"
            }
          }
        },
        "source": {
          "properties": {
            "ip": {
              "type": "ip",
              "ignore_malformed": true
            },
            "ip_recovered": {
              "type": "keyword"
            },
            "port": {
              "type": "integer",
              "ignore_malformed": true
            },
            "geo": {
              "properties": {
                "location": {
                  "type": "geo_point"
                },
                "country_iso_code": {
                  "type": "keyword"
                },
                "city_name": {
                  "type": "keyword"
                }
              }
            },
            "as": {
              "properties": {
                "asn": {
                  "type": "long"
                },
                "organization_name": {
                  "type": "keyword"
                },
                "type": {
                  "type": "keyword"
                }
              }
            },
            "bytes": {
              "type": "long"
            },
            "packets": {
              "type": "long"
            }
          }
        },
        "destination": {
          "properties": {
            "ip": {
              "type": "ip",
              "ignore_malformed": true
            },
            "port": {
              "type": "integer",
              "ignore_malformed": true
            },
            "bytes": {
              "type": "long"
            },
            "packets": {
              "type": "long"
            }
          }
        },
        "network": {
          "properties": {
            "transport": {
              "type": "keyword"
            },
            "protocol": {
              "type": "keyword"
            },
            "community_id": {
              "type": "keyword"
            },
            "fleet_source": { "type": "ip", "ignore_malformed": true },
            "session_id": {
              "type": "keyword"
            },
            "bytes": {
              "type": "long"
            },
            "packets": {
              "type": "long"
            }
          }
        }
      }
    }
  }
}
JSON

# The decoy-side sensor (#1742 decision 8) reuses the Zeek mapping but gets its
# own template so it can carry its own ILM policy -- and so a query can tell
# the two vantage points apart. Higher priority than zeek-events, whose
# pattern also matches, because the more specific one must win.
# #3570: source.as.* (written by geoip-honeypot) must be mapped explicitly,
# as the zeek-events template does. Left to dynamic mapping, the geoip
# processor's string output became `text` in zeek-proxy-v1-conn-2026.10.01
# and any terms agg on source.as.type failed that shard. Applies to indices
# created after this template is PUT; existing ones are not touched.
curl -fsS -X PUT "$es_url/_index_template/zeek-proxy-events" \
  -H 'Content-Type: application/json' \
  --data-binary @- <<'JSON'
{
  "index_patterns": ["zeek-proxy-v1-*"],
  "composed_of": ["apiary-correlation-v1", "apiary-zeek-fields-v1"],
  "priority": 480,
  "template": {
    "settings": {
      "index.default_pipeline": "geoip-honeypot",
      "index.lifecycle.name": "zeek-proxy-60d",
      "index.number_of_replicas": 0,
      "index.mapping.total_fields.limit": 500,
      "index.mapping.ignore_malformed": true,
      "index.refresh_interval": "5s"
    },
    "mappings": {
      "properties": {
        "zeek": { "type": "flattened", "ignore_above": 32000 },
        "zeek_kw": { "properties": {
          "schema": { "type": "byte" },
          "ja4t": { "type": "keyword", "ignore_above": 1024 },
          "ja4l": { "type": "keyword", "ignore_above": 1024 },
          "ja4ls": { "type": "keyword", "ignore_above": 1024 },
          "func": { "type": "keyword", "ignore_above": 1024 },
          "function_name": { "type": "keyword", "ignore_above": 1024 },
          "fc_request": { "type": "keyword", "ignore_above": 1024 },
          "type_id": { "type": "keyword", "ignore_above": 1024 }
        } },
        "event": { "properties": { "sensor": { "type": "keyword" }, "category": { "type": "keyword" } } },
        "source": { "properties": {
          "ip": { "type": "ip", "ignore_malformed": true },
          "ip_recovered": { "type": "keyword" },
          "port": { "type": "integer", "ignore_malformed": true },
          "geo": { "properties": {
            "location": { "type": "geo_point" },
            "country_iso_code": { "type": "keyword" },
            "city_name": { "type": "keyword" }
          } },
          "as": { "properties": {
            "asn": { "type": "long" },
            "organization_name": { "type": "keyword" },
            "type": { "type": "keyword" }
          } }
        } },
        "destination": { "properties": {
          "ip": { "type": "ip", "ignore_malformed": true },
          "port": { "type": "integer", "ignore_malformed": true }
        } },
        "network": { "properties": {
          "transport": { "type": "keyword" },
          "protocol": { "type": "keyword" },
          "community_id": { "type": "keyword" },
          "session_id": { "type": "keyword" },
          "relay_ip": { "type": "ip", "ignore_malformed": true },
          "fleet_source": { "type": "ip", "ignore_malformed": true },
          "community_id_attacker": { "type": "keyword" },
          "relay_unresolved": { "type": "boolean" }
        } }
      }
    }
  }
}
JSON

# #1738 decision 5: the bytes of wire-extracted files, not just their hashes.
#
# The ES store is the record and local disk is transient, so an artefact has
# to survive the VPS being wiped or rebuilt -- which disk-only storage does
# not. Bounded by the extraction policy's own 16 MB per-file cap, so this
# index cannot grow faster than that policy allows.
#
# Stated plainly because it is unusual: this puts attacker-controlled binaries
# inside the search cluster. They are stored as `binary`, which Elasticsearch
# accepts as base64 and does NOT index, analyse or make searchable -- the
# bytes are retrievable and nothing more, with doc_values off so they never
# enter the columnar store either. Nothing in the pipeline decompresses or
# executes them. The searchable half is the metadata beside them: hashes, mime
# type, size, and the connection this came from.
curl -fsS -X PUT "$es_url/_index_template/extracted-files" \
  -H 'Content-Type: application/json' \
  --data-binary @- <<'JSON'
{
  "index_patterns": ["extracted-files-v1-*"],
  "composed_of": ["apiary-correlation-v1"],
  "priority": 470,
  "template": {
    "settings": {
      "index.default_pipeline": "geoip-honeypot",
      "index.lifecycle.name": "extracted-files-30d",
      "index.number_of_replicas": 0,
      "index.mapping.total_fields.limit": 100,
      "index.refresh_interval": "30s"
    },
    "mappings": {
      "properties": {
        "@timestamp": { "type": "date" },
        "event": { "properties": { "sensor": { "type": "keyword" }, "category": { "type": "keyword" } } },
        "file": { "properties": {
          "hash": { "properties": {
            "sha256": { "type": "keyword" },
            "md5": { "type": "keyword" },
            "sha1": { "type": "keyword" }
          } },
          "size": { "type": "long" },
          "mime_type": { "type": "keyword" },
          "source": { "type": "keyword" },
          "extracted_name": { "type": "keyword" },
          "bytes": { "type": "binary", "doc_values": false }
        } },
        "network": { "properties": {
          "community_id": { "type": "keyword" },
          "session_id": { "type": "keyword" },
          "transport": { "type": "keyword" }
        } },
        "source": { "properties": {
          "ip": { "type": "ip", "ignore_malformed": true },
          "port": { "type": "integer", "ignore_malformed": true },
          "geo": { "properties": { "location": { "type": "geo_point" }, "country_iso_code": { "type": "keyword" } } },
          "as": { "properties": { "asn": { "type": "long" }, "organization_name": { "type": "keyword" } } }
        } },
        "destination": { "properties": {
          "ip": { "type": "ip", "ignore_malformed": true },
          "port": { "type": "integer", "ignore_malformed": true }
        } }
      }
    }
  }
}
JSON

# #4654: capture telemetry (Suricata's cumulative counters, Zeek's capture_loss
# records), read by the backend's capture-loss windows. Monthly indices and no
# default pipeline: these are measurements of the collectors, not events.
curl -fsS -X PUT "$es_url/_index_template/capture-stats" \
  -H 'Content-Type: application/json' \
  --data-binary @- <<'JSON'
{
  "index_patterns": ["capture-stats-v1-*"],
  "priority": 470,
  "template": {
    "settings": {
      "index.lifecycle.name": "suricata-60d",
      "index.number_of_replicas": 0,
      "index.mapping.total_fields.limit": 100
    },
    "mappings": {
      "dynamic": false,
      "properties": {
        "@timestamp": { "type": "date" },
        "logset": { "type": "keyword" },
        "zeek_log": { "type": "keyword" }
      }
    }
  }
}
JSON

# APIARY#4522: canarytoken benchmark fires (filebeat.yml routes a line with
# honeypot.self_test here instead of honeypot-v2-*). Same honeypot.* shape as
# a real fire, kept apart so no alert or statistic reads it. No default
# pipeline: these are results of a test, not attacker telemetry to enrich.
# Monthly indices, so the policy keeps each month 30-60 days like zeek-60d.
curl -fsS -X PUT "$es_url/_index_template/canary-selftest-events" \
  -H 'Content-Type: application/json' \
  --data-binary @- <<'JSON'
{
  "index_patterns": ["canary-selftest-v1-*"],
  "priority": 470,
  "template": {
    "settings": {
      "index.lifecycle.name": "canary-selftest-60d",
      "index.number_of_replicas": 0,
      "index.mapping.total_fields.limit": 300,
      "index.mapping.ignore_malformed": true,
      "index.refresh_interval": "5s"
    },
    "mappings": {
      "properties": {
        "honeypot": { "type": "flattened", "ignore_above": 32000 },
        "logset": { "type": "keyword" }
      }
    }
  }
}
JSON

curl -fsS -X PUT "$es_url/_index_template/huginn-events" \
  -H 'Content-Type: application/json' \
  --data-binary @- <<'JSON'
{
  "index_patterns": ["huginn-v1-*"],
  "composed_of": ["apiary-correlation-v1"],
  "priority": 470,
  "template": {
    "settings": {
      "index.default_pipeline": "geoip-honeypot",
      "index.lifecycle.name": "huginn-30d",
      "index.number_of_replicas": 0,
      "index.mapping.total_fields.limit": 300,
      "index.mapping.ignore_malformed": true,
      "index.refresh_interval": "5s"
    },
    "mappings": {
      "properties": {
        "huginn": { "type": "flattened" },
        "event": { "properties": { "sensor": { "type": "keyword" }, "category": { "type": "keyword" } } },
        "source": { "properties": {
          "ip": { "type": "ip", "ignore_malformed": true },
          "port": { "type": "integer", "ignore_malformed": true },
          "geo": { "properties": { "location": { "type": "geo_point" }, "country_iso_code": { "type": "keyword" }, "city_name": { "type": "keyword" } } },
          "as": { "properties": { "asn": { "type": "long" }, "organization_name": { "type": "keyword" }, "type": { "type": "keyword" } } }
        } },
        "destination": { "properties": {
          "ip": { "type": "ip", "ignore_malformed": true },
          "port": { "type": "integer", "ignore_malformed": true }
        } },
        "network": { "properties": { "transport": { "type": "keyword" }, "community_id": { "type": "keyword" }, "fleet_source": { "type": "ip", "ignore_malformed": true } } }
      }
    }
  }
}
JSON

# #1739: Traefik access records. Traefik terminates TLS for the Host-routed
# decoys, so this is the only index that holds their requests in cleartext --
# no wire sensor can read them.
#
# ClientHost and ClientAddr are mapped separately and neither is promoted to
# source.ip by default. ClientAddr is the address Traefik actually accepted the
# connection from; ClientHost is what it resolved as the client after applying
# forwardedHeaders trust. Those differ exactly when a request came through a
# trusted proxy, and conflating them is how #1715 wrote a tunnel address into
# a recording's attacker IP. Keep both, decide downstream.
curl -fsS -X PUT "$es_url/_index_template/traefik-access" \
  -H 'Content-Type: application/json' \
  --data-binary @- <<'JSON'
{
  "index_patterns": ["traefik-v1-*"],
  "composed_of": ["apiary-correlation-v1"],
  "priority": 470,
  "template": {
    "settings": {
      "index.default_pipeline": "geoip-honeypot",
      "index.lifecycle.name": "traefik-30d",
      "index.number_of_replicas": 0,
      "index.mapping.total_fields.limit": 300,
      "index.mapping.ignore_malformed": true,
      "index.refresh_interval": "5s"
    },
    "mappings": {
      "properties": {
        "traefik": { "type": "flattened" },
        "event": { "properties": { "sensor": { "type": "keyword" }, "category": { "type": "keyword" } } },
        "source": { "properties": {
          "ip": { "type": "ip", "ignore_malformed": true },
          "geo": { "properties": { "location": { "type": "geo_point" }, "country_iso_code": { "type": "keyword" }, "city_name": { "type": "keyword" } } },
          "as": { "properties": { "asn": { "type": "long" }, "organization_name": { "type": "keyword" }, "type": { "type": "keyword" } } }
        } },
        "url": { "properties": { "path": { "type": "keyword" }, "domain": { "type": "keyword" } } },
        "http": { "properties": {
          "request": { "properties": { "method": { "type": "keyword" } } },
          "response": { "properties": { "status_code": { "type": "integer" } } }
        } },
        "user_agent": { "properties": { "original": { "type": "keyword", "ignore_above": 1024 } } },
        "network": { "properties": { "protocol": { "type": "keyword" }, "transport": { "type": "keyword" }, "community_id": { "type": "keyword" }, "fleet_source": { "type": "ip", "ignore_malformed": true } } }
      }
    }
  }
}
JSON

# Requests to the platform's own services, without content (filebeat.yml's
# traefik-access input, zeek-proxy/own-services.zeek). Same pipeline, fields and
# lifetime as traefik-access: an address there is resolved as everywhere else
# and network.community_id leads to what the public sensor saw of the same flow.
curl -fsS -X PUT "$es_url/_index_template/own-service" \
  -H 'Content-Type: application/json' \
  --data-binary @- <<'JSON'
{
  "index_patterns": ["own-service-v1-*"],
  "composed_of": ["apiary-correlation-v1"],
  "priority": 470,
  "template": {
    "settings": {
      "index.default_pipeline": "geoip-honeypot",
      "index.lifecycle.name": "traefik-30d",
      "index.number_of_replicas": 0,
      "index.mapping.total_fields.limit": 300,
      "index.mapping.ignore_malformed": true,
      "index.refresh_interval": "5s"
    },
    "mappings": {
      "properties": {
        "own_service": { "type": "keyword" },
        "traefik": { "type": "flattened" },
        "zeek": { "type": "flattened" },
        "event": { "properties": { "sensor": { "type": "keyword" }, "category": { "type": "keyword" } } },
        "source": { "properties": {
          "ip": { "type": "ip", "ignore_malformed": true },
          "geo": { "properties": { "location": { "type": "geo_point" }, "country_iso_code": { "type": "keyword" }, "city_name": { "type": "keyword" } } },
          "as": { "properties": { "asn": { "type": "long" }, "organization_name": { "type": "keyword" }, "type": { "type": "keyword" } } }
        } },
        "url": { "properties": { "path": { "type": "keyword", "ignore_above": 1024 } } },
        "http": { "properties": {
          "request": { "properties": { "method": { "type": "keyword" } } },
          "response": { "properties": { "status_code": { "type": "integer" } } }
        } },
        "network": { "properties": { "protocol": { "type": "keyword" }, "transport": { "type": "keyword" }, "community_id": { "type": "keyword" }, "fleet_source": { "type": "ip", "ignore_malformed": true } } }
      }
    }
  }
}
JSON

# #1972 serving-tier app logs. The dashboard previously had no durable,
# searchable record of what its own HTTP tiers served -- backend-service
# logs vanished with each redeploy's json-file rotation (#1942's invisible
# auth failures were diagnosed from a container that no longer existed),
# so per-request lines now land on Elasticsearch via filebeat's
# dashboard-backend-app / dashboard-backend-mounted-app inputs.
#
# One template covers BOTH backend-service instances: they are the same
# image emitting the same nine fields (plus `credential: dev` on a request the
# dev credential pair authenticated, #3866); only the logset value
# distinguishes them at query time. Their records are pure request metadata -- method,
# path, status, duration, request.id -- plus service/level/event.category;
# nothing here is attacker-controlled beyond url.path, which is mapped as
# plain keyword exactly like traefik-access above (no analysis, capped by
# ignore_malformed on anything weird).
#
# Same index shape as every other family here: plain daily indices, not a
# data stream, delete-only ILM via dashboard-app-30d.
curl -fsS -X PUT "$es_url/_index_template/dashboard-backend-app" \
  -H 'Content-Type: application/json' \
  --data-binary @- <<'JSON'
{
  "index_patterns": ["dashboard-backend-v1-*"],
  "priority": 468,
  "template": {
    "settings": {
      "index.lifecycle.name": "dashboard-app-30d",
      "index.number_of_replicas": 0,
      "index.mapping.ignore_malformed": true,
      "index.refresh_interval": "5s"
    },
    "mappings": {
      "properties": {
        "@timestamp": { "type": "date" },
        "event": { "properties": { "category": { "type": "keyword" } } },
        "service": { "type": "keyword" },
        "level": { "type": "keyword" },
        "request.id": { "type": "keyword" },
        "http.request.method": { "type": "keyword" },
        "url.path": { "type": "keyword", "ignore_above": 1024 },
        "status_code": { "type": "integer" },
        "duration_ms": { "type": "long" },
        "credential": { "type": "keyword" }
      }
    }
  }
}
JSON

# The BFF tier's companion stream (filebeat input dashboard-bff-app): named
# outcomes, not per-request lines -- auth sign-in started/failed/completed
# and future recordNamedEvent call sites. reason carries the trimmed error
# string (#1942's diagnosis now possible months later); role is the closed
# set the auth layer assigns. Usernames are deliberately NOT among the
# emitted fields and therefore not in this mapping either (#1972's privacy
# note holds in both tiers' emitters).
curl -fsS -X PUT "$es_url/_index_template/dashboard-bff-app" \
  -H 'Content-Type: application/json' \
  --data-binary @- <<'JSON'
{
  "index_patterns": ["dashboard-bff-v1-*"],
  "priority": 466,
  "template": {
    "settings": {
      "index.lifecycle.name": "dashboard-app-30d",
      "index.number_of_replicas": 0,
      "index.mapping.ignore_malformed": true,
      "index.refresh_interval": "5s"
    },
    "mappings": {
      "properties": {
        "@timestamp": { "type": "date" },
        "event": { "properties": { "category": { "type": "keyword" }, "action": { "type": "keyword" } } },
        "service": { "type": "keyword" },
        "level": { "type": "keyword" },
        "reason": { "type": "keyword", "ignore_above": 256 },
        "role": { "type": "keyword" }
      }
    }
  }
}
JSON

# #565: dionaea's log_incident ihandler (dionaea_incident.json) -- every
# exploit/download/credential/lifecycle incident dionaea's core emits,
# across every enabled service (SMB/SIP/UPnP/TFTP/etc). Confirmed directly
# against upstream dionaea/lib/dionaea/python/dionaea/log_incident.py's
# handle_incident(): every record is exactly {timestamp, name, origin,
# data} -- the first three consistent across every incident, `data` not
# (different origins reuse the same keys with incompatible value types,
# the reason analysis/filebeat.yml previously left this whole stream as an
# opaque `message` string). Same flattened-for-heterogeneous-keys approach
# honeypot-events-v2's own `honeypot` field already uses, so `data` becomes
# queryable/aggregatable (data.url:*, data.shasum, ...) without a mapping
# explosion. Own index (not folded into honeypot-v2-*): a different record
# shape entirely (top-level origin/data, not the honeypot.* envelope every
# other sensor writes), and dashboard/classify.go's own dionaea-incident
# handler (~line 427) reads this file directly off disk, unaffected either
# way -- this is purely an additive ES-only path. Plain daily indices, not
# a data stream, same reasoning as portbridge-events above.
#
# ignore_above:32000 on `data` below (#1295/#1296): same fix, same reason
# as honeypot-events-v2's `honeypot` field above -- confirmed live 33 of
# the 66 dead-lettered documents #1295 found were this field rejecting an
# oversized dionaea incident value (SMB exploit payloads routinely carry a
# multi-KB+ embedded binary blob in `data`).
curl -fsS -X PUT "$es_url/_index_template/dionaea-incidents" \
  -H 'Content-Type: application/json' \
  --data-binary @- <<'JSON'
{
  "index_patterns": ["dionaea-incidents-v1-*"],
  "priority": 465,
  "template": {
    "settings": {
      "index.lifecycle.name": "dionaea-incidents-30d",
      "index.number_of_replicas": 0,
      "index.mapping.total_fields.limit": 200,
      "index.mapping.ignore_malformed": true,
      "index.refresh_interval": "5s"
    },
    "mappings": {
      "properties": {
        "timestamp": { "type": "date" },
        "name": { "type": "keyword" },
        "origin": { "type": "keyword" },
        "data": { "type": "flattened", "ignore_above": 32000 }
      }
    }
  }
}
JSON

# #378: Ghidra/sandbox/GitHub-analysis/workbench-run results, ingested by
# analysis/es-results-importer/importer.py (previously local-disk-only JSON
# files, per the issue's gap analysis). Each result document is heterogeneous
# and fairly deep (Ghidra alone has functions/capa/floss/lief/revdeck
# sub-objects), so -- same call as honeypot-events-v2's `honeypot` field --
# the full result is mapped `flattened` under a source-namespaced field
# rather than hand-mapping every nested key, and only the handful of fields
# actually needed for filtering/sorting/cross-index correlation are promoted
# to real types. file.hash.sha256 uses the same ECS field
# honeypot-events-v2 already populates from Dionaea's shasum, so a single
# query across honeypot-v2-*,ghidra-analysis-v1,sandbox-analysis-v1,
# github-analysis-v1 for one hash returns the raw capture event and every
# analysis result for that sample in one pass. 180d retention (not 30d like
# raw events): a completed analysis report is the valuable, expensive-to-
# regenerate artifact, not high-volume raw telemetry. Plain single indices,
# not data streams -- importer overwrites by deterministic _id (sha256, job
# id, or run id) rather than appending, so there is nothing to roll over.
#
# ignore_above on the flattened field: found live (2026-08-02) importing real
# sandbox results -- flattened stores each leaf value as a Lucene keyword
# term, and sandbox.stdout/runner_log routinely carry multi-KB dmesg/boot
# output past Lucene's 32766-byte term limit, which fails the *entire*
# document, not just that one leaf. This comment used to claim
# honeypot-events-v2's own `honeypot` field never needed the same guard
# ("short per-sensor values only, never hit this") -- found live (#1295,
# 2026-08-12) that was wrong: a real MSSQL CLR-assembly RCE attempt landed
# a multi-hundred-KB command string there, dead-lettering the whole
# document. `honeypot` and dionaea-incidents' `data` both got the same
# ignore_above:32000 guard added above/below once this was found.
# ignore_above makes ES skip indexing (not storing) an overlong leaf
# instead -- still present and returned in _source/the document view, just
# not term-searchable.
for spec in \
  "ghidra-analysis-v1:ghidra" \
  "sandbox-analysis-v1:sandbox" \
  "github-analysis-v1:github_analysis" \
  "workbench-runs-v1:workbench" \
  "cape-analysis-v1:cape" \
  "revdeck-analysis-v1:revdeck" \
  "yara-analysis-v1:yara"
do
  index_name=${spec%%:*}
  ns=${spec#*:}
  curl -fsS -X PUT "$es_url/_index_template/${index_name%-v1}" \
    -H 'Content-Type: application/json' \
    --data-binary "$(cat <<JSON
{
  "index_patterns": ["${index_name}"],
  "priority": 460,
  "template": {
    "settings": {
      "index.lifecycle.name": "analysis-results-180d",
      "index.number_of_replicas": 0,
      "index.mapping.total_fields.limit": 500,
      "index.mapping.ignore_malformed": true,
      "index.refresh_interval": "30s"
    },
    "mappings": {
      "properties": {
        "${ns}": { "type": "flattened", "ignore_above": 32000 },
        "@timestamp": { "type": "date" },
        "event": { "properties": { "category": { "type": "keyword" } } },
        "file": { "properties": { "hash": { "properties": { "sha256": { "type": "keyword" } } } } },
        "exit_status": { "type": "keyword" },
        "risk_level": { "type": "keyword" },
        "risk_score": { "type": "integer", "ignore_malformed": true },
        "family": { "type": "keyword" },
        "platform": { "type": "keyword" }
      }
    }
  }
}
JSON
    )" >/dev/null
done

# #638/#763: Ghidra per-sample report HTML + call-graph SVG, mirrored by
# es-results-importer's own binary sources (ghidra_report_html/
# ghidra_callgraph_svg, importer.py) -- the two binary artifacts
# dashboard/ghidra.go used to os.Open straight off GHIDRA_RESULTS_DIR.
# Shares ghidra-analysis-v1's own 180d ILM policy (analysis-results-180d)
# rather than cowrie-ttylog-v1's "no ILM, keep forever" posture just below:
# unlike a TTY recording (operator-significant evidence in its own right),
# a report/callgraph is purely a derived attachment to its ghidra-
# analysis-v1 result and is meaningless on its own once that result has
# aged out, so it should expire on the same schedule as the result it
# belongs to, not outlive it.
curl -fsS -X PUT "$es_url/_index_template/ghidra-report-artifacts" \
  -H 'Content-Type: application/json' \
  --data-binary '{
  "index_patterns": ["ghidra-report-artifacts-v1"],
  "priority": 460,
  "template": {
    "settings": {
      "index.lifecycle.name": "analysis-results-180d",
      "index.number_of_replicas": 0,
      "index.refresh_interval": "30s",
      "index.mapping.total_fields.limit": 50
    },
    "mappings": {
      "properties": {
        "sha256": { "type": "keyword" },
        "kind": { "type": "keyword" },
        "filename": { "type": "keyword" },
        "content_type": { "type": "keyword" },
        "size_bytes": { "type": "long" },
        "imported_at": { "type": "date" },
        "data_base64": { "type": "binary" }
      }
    }
  }
}' >/dev/null

# #638/#764: sandbox export artifacts (guest/host PCAP, diagnostics ZIP),
# mirrored by es-results-importer's own chunked binary sources -- the
# artifacts dashboard/sandbox.go used to os.Open straight off
# sandboxResultsDirs(). Chunked because a single document (even base64'd
# generously the way the smaller ghidra-report-artifacts-v1 above does)
# can't hold a 64MB PCAP -- one document per chunk instead, doc _id
# "<job>:<kind>:<chunk_index>". Same 180d ILM as sandbox-analysis-v1 (its
# own template a few dozen lines up) for the same reasoning as
# ghidra-report-artifacts-v1's own comment above: these are derived
# attachments to that result, meaningless once it's aged out, not
# standalone evidence.
curl -fsS -X PUT "$es_url/_index_template/sandbox-export-artifacts" \
  -H 'Content-Type: application/json' \
  --data-binary '{
  "index_patterns": ["sandbox-export-artifacts-v1"],
  "priority": 460,
  "template": {
    "settings": {
      "index.lifecycle.name": "analysis-results-180d",
      "index.number_of_replicas": 0,
      "index.refresh_interval": "30s",
      "index.mapping.total_fields.limit": 50
    },
    "mappings": {
      "properties": {
        "job": { "type": "keyword" },
        "kind": { "type": "keyword" },
        "filename": { "type": "keyword" },
        "content_type": { "type": "keyword" },
        "chunk_index": { "type": "integer" },
        "total_chunks": { "type": "integer" },
        "size_bytes": { "type": "long" },
        "imported_at": { "type": "date" },
        "data_base64": { "type": "binary" }
      }
    }
  }
}' >/dev/null

# #494: dashboard-owned operational alert-rule state (campaign detection,
# stale sensor feeds, activity spikes, ES pipeline health, OT command
# detection, YARA hits, sandbox failures -- ack/cooldown bookkeeping, not
# sensor telemetry). Written directly by the dashboard itself via
# doc-level PUT (dashboard/elastic.go's docGet/docIndex), not through the
# Python importer's flattened-namespace pattern the analysis-results
# indices above use -- the whole small, low-cardinality record is mapped at
# the top level. No ILM policy: this is bookkeeping an operator's
# acknowledgment should not silently expire out from under them, and the
# record count is bounded by how many distinct alert keys the stack
# produces (dozens, not millions), not by event volume.
curl -fsS -X PUT "$es_url/_index_template/dashboard-alert-state" \
  -H 'Content-Type: application/json' \
  --data-binary '{
  "index_patterns": ["dashboard-alert-state-v1"],
  "priority": 460,
  "template": {
    "settings": {
      "index.number_of_replicas": 0,
      "index.refresh_interval": "1s"
    },
    "mappings": {
      "properties": {
        "Key": { "type": "keyword" },
        "Message": { "type": "text" },
        "Link": { "type": "keyword" },
        "FirstSeen": { "type": "date" },
        "LastSeen": { "type": "date" },
        "LastNotified": { "type": "date" },
        "Count": { "type": "integer" },
        "Acknowledged": { "type": "boolean" }
      }
    }
  }
}' >/dev/null

# #1147: dashboard-owned "Report a problem" button submissions. Append-only
# (one fresh document per report, deterministic _id per problem_reports.go),
# so this is a plain index like dashboard-alert-state-v1 above rather than a
# CAS-updated singleton doc like dashboard-config-v1 below. Captured content
# (action trail, console errors, API bodies, DOM snapshot) is heterogeneous
# and can legitimately be large, so it stays `flattened` -- same reasoning
# workbench-runs-v1 already uses above -- while the handful of fields an
# admin actually filters/sorts by (status, submitted_by, submitted_at) are
# promoted to real types. No ILM: an open bug report should not silently
# expire, same posture as dashboard-alert-state-v1.
curl -fsS -X PUT "$es_url/_index_template/dashboard-problem-reports" \
  -H 'Content-Type: application/json' \
  --data-binary '{
  "index_patterns": ["dashboard-problem-reports-v1"],
  "priority": 460,
  "template": {
    "settings": {
      "index.number_of_replicas": 0,
      "index.refresh_interval": "1s",
      "index.mapping.total_fields.limit": 100
    },
    "mappings": {
      "properties": {
        "id": { "type": "keyword" },
        "submitted_at": { "type": "date" },
        "submitted_by": { "type": "keyword" },
        "submitted_by_name": { "type": "keyword" },
        "page": { "type": "keyword" },
        "status": { "type": "keyword" },
        "expected": { "type": "text" },
        "actual": { "type": "text" },
        "action_trail": { "type": "flattened", "ignore_above": 32000 },
        "console_errors": { "type": "flattened", "ignore_above": 32000 },
        "network_failures": { "type": "flattened", "ignore_above": 32000 },
        "api_calls": { "type": "flattened", "ignore_above": 32000 },
        "dom_snapshot": { "type": "text" },
        "user_agent": { "type": "keyword" }
      }
    }
  }
}' >/dev/null

# #787: dashboard-config-v1 / dashboard-users-v1 / dashboard-reports-
# definitions-v1 -- singleton documents (one fixed id per index: "config",
# "users", "definitions") replacing what used to be local files on the
# dashboard's shared /state volume. Each replica cached its local file in
# memory forever after loading it once at startup, so a setting/preference/
# report-definition change made through one replica was invisible to the
# other until it was restarted -- confirmed live, this 404'd /agent-campaigns
# on every other page load once an admin toggled a feature flag. Moved to
# Elasticsearch, the one backend both replicas already treat as shared
# source of truth (dashboard/settings_store_es.go). Writers use compare-and-
# swap (docGet's _seq_no/_primary_term, dashboard/elastic.go), same idiom as
# dashboard-alert-state-v1 above; readers poll every few seconds instead of
# caching forever.
#
# payload is "flattened", not field-by-field like dashboard-workbench-runs-v1
# below: every read of these three documents is docGet by the fixed
# singleton id, never _search, so there's no query use case field-level
# mapping would serve -- while dashboardConfig's schema (settingsSchemaVersion
# already at 4) and the open-ended user/report-definition arrays would make
# explicit field mapping pure maintenance overhead with real mapping-conflict
# risk across schema revisions, for zero query benefit.
for dashboard_settings_index in dashboard-config-v1 dashboard-users-v1 dashboard-reports-definitions-v1; do
  curl -fsS -X PUT "$es_url/_index_template/${dashboard_settings_index}" \
    -H 'Content-Type: application/json' \
    --data-binary '{
  "index_patterns": ["'"${dashboard_settings_index}"'"],
  "priority": 460,
  "template": {
    "settings": {
      "index.number_of_replicas": 0,
      "index.refresh_interval": "1s"
    },
    "mappings": {
      "properties": {
        "schema_version": { "type": "integer" },
        "revision": { "type": "long" },
        "updated": { "type": "date" },
        "payload": { "type": "flattened", "ignore_above": 32000 }
      }
    }
  }
}' >/dev/null
done

# Static-analysis cache (payload_analysis.go's staticAnalysisFor): the pure-
# function-of-bytes half of a payload's analysis (hashes, entropy, extracted
# strings/IOCs, static risk score) -- content-hash keyed and immutable once
# written (the same bytes always produce the same analysis), unlike
# dashboard-alert-state-v1's mutable ack/cooldown records above, so this
# needs no seq_no/if_match update path, only get-or-create. Bounded by
# docIndexMaxBytes (2MB, dashboard/elastic.go) at write time -- this holds a
# capped preview/string-extraction summary, never raw payload bytes.
curl -fsS -X PUT "$es_url/_index_template/dashboard-static-analysis" \
  -H 'Content-Type: application/json' \
  --data-binary '{
  "index_patterns": ["dashboard-static-analysis-v1"],
  "priority": 460,
  "template": {
    "settings": {
      "index.number_of_replicas": 0,
      "index.refresh_interval": "30s",
      "index.mapping.total_fields.limit": 200
    },
    "mappings": {
      "properties": {
        "Fingerprint": { "type": "keyword" },
        "Analysis": {
          "properties": {
            "SHA256": { "type": "keyword" },
            "MD5": { "type": "keyword" },
            "SHA1": { "type": "keyword" },
            "MIME": { "type": "keyword" },
            "ScriptType": { "type": "keyword" },
            "StaticRiskLevel": { "type": "keyword" },
            "StaticRiskScore": { "type": "integer" },
            "EntropyValue": { "type": "float" },
            "PackedLikely": { "type": "boolean" },
            "Truncated": { "type": "boolean" }
          }
        }
      }
    }
  }
}' >/dev/null

# Payload inventory (#483, payloads_data.go's scanPayloads/indexPayloadInventory):
# Elasticsearch is now the sole source /payloads reads from -- no local
# disk-scan fallback (see payloadInventoryIndex's own comment in
# payloads_data.go). Documents are the same capturedFile shape scanPayloads
# has always built, keyed by hash; Preview is a hex-dump of a capped 512-byte
# head, never raw payload bytes, backstopped by docIndexMaxBytes at write
# time. Every dashboard instance's own periodic disk scan indexes into this
# same index, so mount-path differences between instances don't affect what
# any instance serves.
curl -fsS -X PUT "$es_url/_index_template/dashboard-payload-inventory" \
  -H 'Content-Type: application/json' \
  --data-binary '{
  "index_patterns": ["dashboard-payload-inventory-v1"],
  "priority": 460,
  "template": {
    "settings": {
      "index.number_of_replicas": 0,
      "index.refresh_interval": "30s",
      "index.mapping.total_fields.limit": 200
    },
    "mappings": {
      "properties": {
        "Hash": { "type": "keyword" },
        "Size": { "type": "long" },
        "Mtime": { "type": "keyword" },
        "MIME": { "type": "keyword" },
        "Kind": { "type": "keyword" },
        "KindCode": { "type": "keyword" },
        "Platform": { "type": "keyword" },
        "Dynamic": { "type": "boolean" },
        "Sources": { "type": "keyword" },
        "Copies": { "type": "integer" },
        "PreviewTruncated": { "type": "boolean" }
      }
    }
  }
}' >/dev/null

# Generated PDF reports (#475, reports_es.go): metadata plus the base64-
# encoded PDF bytes itself, so any dashboard instance can serve a
# previously generated report regardless of which instance produced it --
# unlike the payload/static-analysis indices above, this one legitimately
# stores a real binary artifact (a dashboard-generated document, not raw
# captured malware), hence the larger per-document size expectation
# (docIndexSized's own generatedReportMaxBytes cap, not the blanket 2MB
# docIndexMaxBytes bookkeeping-record guard). No ILM: retention is enforced
# by application-level pruning (reportStore.maxGenerated) instead of age,
# since an operator may want to keep an old report much longer than a fixed
# window suggests.
curl -fsS -X PUT "$es_url/_index_template/dashboard-generated-reports" \
  -H 'Content-Type: application/json' \
  --data-binary '{
  "index_patterns": ["dashboard-generated-reports-v1"],
  "priority": 460,
  "template": {
    "settings": {
      "index.number_of_replicas": 0,
      "index.refresh_interval": "1s",
      "index.mapping.total_fields.limit": 50
    },
    "mappings": {
      "properties": {
        "id": { "type": "keyword" },
        "definition_id": { "type": "keyword" },
        "name": { "type": "text" },
        "template": { "type": "keyword" },
        "theme": { "type": "keyword" },
        "title": { "type": "text" },
        "size_bytes": { "type": "long" },
        "created_at": { "type": "date" },
        "origin": { "type": "keyword" },
        "pdf_base64": { "type": "binary" },
        "evidence_json": { "type": "keyword", "index": false, "doc_values": false }
      }
    }
  }
}' >/dev/null

# Cowrie TTY session recordings (#638/#612, es-results-importer's
# cowrie_ttylog source): the dashboard must not read these off the
# `/logs/cowrie/tty` bind mount (#611) directly either, so the importer
# base64-encodes each file straight into its own document here, keyed by
# the filename cowrie itself already renames the file to on session close
# (its own sha256 content hash, ttylog.py's ttylog_inputhash) -- naturally
# idempotent, a re-import of the same file overwrites the same doc rather
# than duplicating it, and no id_fields lookup is needed the way the
# JSON-payload indices above need one. No ILM: these are content-addressed,
# immutable once written, and operator-significant evidence -- the same
# "keep, don't age out" treatment #611 gave the raw file (no retention
# handling in log-maintenance.sh, matching cowrie's own downloads/ dir).
curl -fsS -X PUT "$es_url/_index_template/cowrie-ttylog" \
  -H 'Content-Type: application/json' \
  --data-binary '{
  "index_patterns": ["cowrie-ttylog-v1"],
  "priority": 460,
  "template": {
    "settings": {
      "index.number_of_replicas": 0,
      "index.refresh_interval": "30s",
      "index.mapping.total_fields.limit": 50
    },
    "mappings": {
      "properties": {
        "shasum": { "type": "keyword" },
        "size_bytes": { "type": "long" },
        "imported_at": { "type": "date" },
        "ttylog_base64": { "type": "binary" }
      }
    }
  }
}' >/dev/null

# Payload Workbench runs (#405 follow-up, workbench_es.go): the run's own
# document ID IS its idempotency key (workbenchIdempotency's deterministic
# hash of payload+recipe+analyzer selection, prefixed "run_"), so a duplicate
# submission is detected by an ES op_type=create 409 rather than a directory
# scan -- correct across multiple dashboard instances, unlike the single-
# process mutex this replaced. Mutable after creation (children transition
# queued -> running -> completed as async analyzers report back), so updates
# go through docGet/docIndex with if_seq_no/if_primary_term CAS, not create-
# only. No ILM: retention is enforced by workbenchMaxRuns at submission time,
# not by age.
# #4338: run options grew (control mode, automation profile); the embedded
# automation profile is kept in _source only (enabled: false), and the field
# limit is 500 (the live index was raised by hand on 2026-12-04 when a run
# with a profile hit 200).
# #4402: keep malformed nonempty revocations in _source (still denied)
# and quarantine them in _ignored, outside date searches and sorting.
# Existing indices need the snapshot migration in docs/workbench-share-dates.md.
curl -fsS -X PUT "$es_url/_index_template/dashboard-run-share-access" \
  -H 'Content-Type: application/json' \
  --data-binary '{
  "index_patterns": ["dashboard-run-share-access-v1"],
  "priority": 460,
  "template": {
    "settings": { "index.number_of_replicas": 0 },
    "mappings": {
      "properties": {
        "locked_at": { "type": "date", "ignore_malformed": true },
        "last_access_at": { "type": "date", "ignore_malformed": true },
        "entries": { "properties": { "at": { "type": "date", "ignore_malformed": true } } }
      }
    }
  }
}' >/dev/null
curl -fsS -X PUT "$es_url/_index_template/dashboard-workbench-runs" \
  -H 'Content-Type: application/json' \
  --data-binary '{
  "index_patterns": ["dashboard-workbench-runs-v1"],
  "priority": 460,
  "template": {
    "settings": {
      "index.number_of_replicas": 0,
      "index.refresh_interval": "1s",
      "index.mapping.total_fields.limit": 500
    },
    "mappings": {
      "properties": {
        "schema_version": { "type": "integer" },
        "id": { "type": "keyword" },
        "payload_sha256": { "type": "keyword" },
        "payload_kind": { "type": "keyword" },
        "owner": { "type": "keyword" },
        "recipe_id": { "type": "keyword" },
        "recipe_revision": { "type": "integer" },
        "recipe_name": { "type": "keyword" },
        "idempotency_key": { "type": "keyword" },
        "state": { "type": "keyword" },
        "created_at": { "type": "date" },
        "updated_at": { "type": "date" },
        "archived": { "type": "boolean" },
        "expires_at": { "type": "date", "ignore_malformed": true },
        "archived_at": { "type": "date" },
        "archived_by": { "type": "keyword" },
        "tag_log": { "type": "object", "enabled": false },
        "attempt_log": { "type": "object", "enabled": false },
        "cleanup_pending": { "type": "boolean" },
        "updates_due": {
          "properties": {
            "at": { "type": "date" },
            "outcome": { "type": "boolean" },
            "tags": { "type": "keyword" }
          }
        },
        "children": {
          "properties": {
            "analyzer_id": { "type": "keyword" },
            "display_name": { "type": "keyword" },
            "state": { "type": "keyword" },
            "reason": { "type": "text" },
            "summary": { "type": "text" },
            "result_url": { "type": "keyword" },
            "created_at": { "type": "date" },
            "updated_at": { "type": "date" },
            "deadline": { "type": "date" },
            "queue_deadline": { "type": "date" },
            "started_at": { "type": "date" },
            "attempts": { "type": "integer" },
            "retryable": { "type": "boolean" },
            "cancelable": { "type": "boolean" },
            "detonates": { "type": "boolean" },
            "gpu_consuming": { "type": "boolean" },
            "local_only": { "type": "boolean" },
            "stale": { "type": "boolean" },
            "run_options": { "properties": { "automation": { "type": "object", "enabled": false } } }
          }
        },
        "shares": {
          "properties": {
            "id": { "type": "text", "fields": { "keyword": { "type": "keyword", "ignore_above": 256 } } },
            "label": { "type": "text", "fields": { "keyword": { "type": "keyword", "ignore_above": 256 } } },
            "created_by": { "type": "text", "fields": { "keyword": { "type": "keyword", "ignore_above": 256 } } },
            "created_at": { "type": "date" },
            "expires_at": { "type": "date" },
            "revoked_at": { "type": "date", "format": "strict_date_time||strict_date_time_no_millis", "ignore_malformed": true }
          }
        }
      }
    }
  }
}' >/dev/null
# apiary-dashboard#607: the archive flag, added after the index first existed.
# APIARY#4399: tag_log, the run tags with their history; kept in the document
# and never searched, so it is not indexed (a label that looks like a date must
# not decide the field's type). APIARY#4697: attempt_log, one record per attempt,
# is kept the same way. APIARY#4705: updates_due, what the followers of a finished
# run are not told of yet. A mapping update only adds properties, so this
# is safe to repeat; an index that does not exist yet takes them from the
# template above.
if curl -fsS -o /dev/null "$es_url/dashboard-workbench-runs-v1"; then
  curl -fsS -X PUT "$es_url/dashboard-workbench-runs-v1/_mapping" -H 'Content-Type: application/json' \
    --data-binary '{"properties": {"archived": {"type": "boolean"}, "archived_at": {"type": "date"}, "archived_by": {"type": "keyword"}, "tag_log": {"type": "object", "enabled": false}, "attempt_log": {"type": "object", "enabled": false}, "cleanup_pending": {"type": "boolean"}, "updates_due": {"properties": {"at": {"type": "date"}, "outcome": {"type": "boolean"}, "tags": {"type": "keyword"}}}}}' >/dev/null
fi

# APIARY#4705: the filters an account follows finished runs with, and its inbox
# of the runs that matched. The backend removes updates after 90 days; an
# account's filters stay until it removes them.
curl -fsS -X PUT "$es_url/_index_template/dashboard-run-subscriptions" \
  -H 'Content-Type: application/json' \
  --data-binary '{
  "index_patterns": ["dashboard-run-subscriptions-v1"],
  "priority": 460,
  "template": {
    "settings": { "index.number_of_replicas": 0, "index.refresh_interval": "1s" },
    "mappings": {
      "dynamic": false,
      "properties": {
        "id": { "type": "keyword" },
        "owner": { "type": "keyword" },
        "paused": { "type": "boolean" },
        "created_at": { "type": "date" }
      }
    }
  }
}' >/dev/null
curl -fsS -X PUT "$es_url/_index_template/dashboard-run-updates" \
  -H 'Content-Type: application/json' \
  --data-binary '{
  "index_patterns": ["dashboard-run-updates-v1"],
  "priority": 460,
  "template": {
    "settings": { "index.number_of_replicas": 0, "index.refresh_interval": "1s" },
    "mappings": {
      "dynamic": false,
      "properties": {
        "id": { "type": "keyword" },
        "owner": { "type": "keyword" },
        "subscription_id": { "type": "keyword" },
        "run_id": { "type": "keyword" },
        "due_at": { "type": "date" },
        "delivered_at": { "type": "date" }
      }
    }
  }
}' >/dev/null

# Payload Workbench recipes (#405 follow-up, workbench_es.go): each revision
# is its own immutable ES document keyed "<id>:<revision>" and written with
# op_type=create, so a genuine race on the same revision number conflicts
# instead of silently overwriting -- revisions are append-only, never
# mutated in place. No ILM: an operator's saved recipe should not silently
# expire.
curl -fsS -X PUT "$es_url/_index_template/dashboard-workbench-recipes" \
  -H 'Content-Type: application/json' \
  --data-binary '{
  "index_patterns": ["dashboard-workbench-recipes-v1"],
  "priority": 460,
  "template": {
    "settings": {
      "index.number_of_replicas": 0,
      "index.refresh_interval": "1s",
      "index.mapping.total_fields.limit": 200
    },
    "mappings": {
      "properties": {
        "schema_version": { "type": "integer" },
        "id": { "type": "keyword" },
        "revision": { "type": "integer" },
        "name": { "type": "keyword" },
        "description": { "type": "text" },
        "owner": { "type": "keyword" },
        "scope": { "type": "keyword" },
        "created_at": { "type": "date" },
        "analyzers": {
          "properties": {
            "analyzer_id": { "type": "keyword" },
            "options": {
              "properties": {
                "timeout_seconds": { "type": "integer" },
                "max_queue_age_seconds": { "type": "integer" },
                "retry_limit": { "type": "integer" }
              }
            }
          }
        }
      }
    }
  }
}' >/dev/null

curl -fsS -X PUT "$es_url/_index_template/honeypot-dead-letter" \
  -H 'Content-Type: application/json' \
  --data-binary '{"index_patterns":["dead-letter-honeypot*"],"priority":450,"template":{"settings":{"index.lifecycle.name":"dead-letter-60d","index.number_of_replicas":0}}}' >/dev/null

# #4336: a monthly index has the name of the daily index of the 1st, so one that
# was still daily when the cadence changed must not expire on the daily age with
# the rest of its month in it. A missing wildcard is harmless.
curl -fsS -X PUT "$es_url/suricata-v2-*.01,-suricata-v2-alert-*,-suricata-v2-dns-*,-suricata-v2-tls-*/_settings?allow_no_indices=true" \
  -H 'Content-Type: application/json' \
  -d '{"index.lifecycle.name":"suricata-60d"}' >/dev/null || true
# Adopt indices created before this policy was introduced.
curl -fsS -X PUT "$es_url/.ds-honeypot-v2-*/_settings?allow_no_indices=true&expand_wildcards=all" \
  -H 'Content-Type: application/json' \
  -d '{"index.lifecycle.name":"honeypot-30d"}' >/dev/null || true

# #1375: dionaea writes one plain date-suffixed index per day, so rollover is
# already performed by Filebeat's index name and there is no write alias for
# ILM to roll. These indices were previously attached to honeypot-30d (the
# rollover policy required by the honeypot-v2 data stream) and consequently
# entered ERROR at check-rollover-ready. Elasticsearch's supported policy
# switch sequence is remove first, then apply the new policy; assigning a new
# name directly can retain the old cached hot-phase definition and silently
# fail. Removing also clears the existing ERROR metadata, so the newly applied
# delete-only policy starts cleanly and no _ilm/retry of the invalid rollover
# step is needed. Inspect each current policy first: setup runs on every deploy,
# and removing/reapplying the already-correct policy each time would needlessly
# reset ILM execution metadata for healthy indices.
curl -fsS "$es_url/_cat/indices/dionaea-incidents-v1-*?h=index&allow_no_indices=true" 2>/dev/null |
  while IFS= read -r index; do
    [ -n "$index" ] || continue
    lifecycle=$(curl -fsS "$es_url/$index/_settings/index.lifecycle.name?flat_settings=true")
    case "$lifecycle" in
      *'"index.lifecycle.name":"dionaea-incidents-30d"'*) continue ;;
      *'"index.lifecycle.name":"honeypot-30d"'*)
        curl -fsS -X POST "$es_url/$index/_ilm/remove" >/dev/null
        ;;
    esac
    curl -fsS -X PUT "$es_url/$index/_settings" \
      -H 'Content-Type: application/json' \
      -d '{"index.lifecycle.name":"dionaea-incidents-30d"}' >/dev/null
  done

# This is intentionally a single-node analysis cluster. Replica shards cannot
# be allocated here and only make cluster health yellow; primaries retain data.
curl -fsS -X PUT "$es_url/_all/_settings?expand_wildcards=all" \
  -H 'Content-Type: application/json' \
  -d '{"index.number_of_replicas":0}' >/dev/null || true

# #787: the PUT above only reaches indices that already exist the moment this
# script runs. auth-events-worker-state, auth-failure-events, ml-anomalies,
# ml-worker-metrics, ml-worker-state, dashboard-intelligence-archive-v1, and
# dashboard-payload-bytes-v1 have no index template of their own (they're
# dynamically created on each producer's first write, which can happen well
# after this script's one-time pass) -- confirmed live, all seven picked up
# Elasticsearch's built-in default of 1 replica instead and sat permanently
# yellow on this single-node cluster. A lowest-priority catch-all template
# closes this for good: every other template above sets its own
# number_of_replicas explicitly and outranks this one on priority, so this
# only ever applies to an index nothing more specific already covers.
#
# #3343: the "EXCEPT arkime_sessions3-*/arkime_history_v1-*, explicitly
# excluded below" claim that used to stand here was simply false. Composable
# index templates have no exclusion syntax, so the "-arkime_..." entries this
# template carried matched nothing but literal index names -- the "*" really
# did match every arkime_sessions3-* index. The inert entries are gone, and so
# is any pretence that this catch-all leaves Arkime alone. It does not.
#
# That is not only a mapping wart, it is why Arkime could not be installed at
# all. Elasticsearch applies NO legacy template to an index once ANY
# composable template matches it (even a priority-1 catch-all like this one
# wins outright over a legacy template, which has no priority concept at all),
# and it refuses the reverse direction outright:
#
#   illegal_argument_exception: legacy template [arkime_sessions3_template] has
#   index patterns [arkime_sessions3-*] matching patterns from existing
#   composable templates [single-node-replica-default, ...] -- use composable
#   templates (/_index_template) instead
#
# `db.pl init` DELETEs and re-creates all three of Arkime's legacy templates,
# so against this catch-all it fails and exits 255, and Arkime ends up with no
# session indices at all while hp-arkime-capture and -viewer both look healthy.
#
# arkime-init now owns Arkime's mappings properly: it deletes this catch-all
# for the duration of db.pl, puts it straight back afterwards, and translates
# Arkime's own legacy templates into full composable equivalents at priority 11
# -- above this priority-1 one -- so the real field typing wins. See
# arkime/composable-templates.js. That is what replaced the
# arkime-sessions3-ip-fix fragment which used to stand below: it decided every
# sessions index alone (firstPacket long, no wordSplit analyzer, 1 replica) and
# left source.ip/destination.ip as text + .keyword, breaking session-detail
# lookups outright ("TypeError: Cannot create property 'keyword' on string" in
# Arkime's own viewer, since it assumes an object-typed IP field it can attach
# a .keyword accessor to).
#
# Waiting for Arkime's own legacy template before adding this catch-all is
# still worth doing -- it is the common case and needs no shadow/restore cycle
# at all -- but it is no longer load-bearing, since arkime-init now handles
# either order itself. It stays bounded and non-fatal: this script must not
# depend on arkime-init succeeding, or one Arkime failure would block every
# template here.
arkime_legacy_wait=60
while [ "$arkime_legacy_wait" -gt 0 ]; do
  if curl -fsS -o /dev/null "$es_url/_template/arkime_sessions3_template" 2>/dev/null; then
    echo "elasticsearch-setup: Arkime legacy template present, adding the composable catch-all"
    break
  fi
  sleep 2
  arkime_legacy_wait=$((arkime_legacy_wait - 2))
done
if [ "$arkime_legacy_wait" -le 0 ]; then
  echo "elasticsearch-setup: Arkime legacy template did not appear within 60s --" \
    "adding the composable catch-all anyway (arkime-init may be disabled; if it" \
    "runs later it shadows this template and regenerates Arkime's own, so the" \
    "worst case is a needless shadow/restore cycle, not a failure -- #3343)"
fi

curl -fsS -X PUT "$es_url/_index_template/single-node-replica-default" \
  -H 'Content-Type: application/json' \
  --data-binary '{"index_patterns":["*"],"priority":1,"template":{"settings":{"index.number_of_replicas":0}}}' >/dev/null

# #3283: arkime_sessions3-*'s retention is NOT here, with the other twelve
# policies, and that placement is the fix rather than an omission. This
# script's own catch-all cannot reach that family: since #3343 its pattern is
# a bare "*", so it really does match arkime_sessions3-* -- what keeps it off
# that family is that the composable template arkime-init generates for it
# outranks this one on priority, and composable templates replace rather than
# merge, so nothing set here would survive to govern an index. The generated
# template is also what creates those indices. An index template naming an
# ILM policy that does not exist yet fails index creation outright. This job
# and arkime-init are independent one-shots that race -- the wait above exists
# because of exactly that -- and arkime-capture waits only on arkime-init.done,
# so a policy created here could not be relied on to exist before the first
# sessions index is created. composable-templates.js therefore installs
# arkime-sessions-30d immediately before the template that names it, and
# adopts the indices already on disk in the same run. One definition, one
# owner, an ordering that cannot lose.

echo
echo "elasticsearch-setup: GeoIP, retention policies, and event templates installed"
