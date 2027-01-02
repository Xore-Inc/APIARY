#!/usr/bin/env bash
# #4075/#4076: the session key and the CVE / MITRE ATT&CK enrichment that
# elasticsearch-setup.sh installs, end to end on a real Elasticsearch: the
# whole setup script runs against a throwaway node (knowledge indices, enrich
# policies, component template, apiary-threat-enrich, geoip-honeypot), a
# minimal knowledge set is loaded the way upstream-knowledge-sync.py loads
# it, and documents of several families are simulated through the pipeline.
#
# Asserts: records of one flow from different families share session.id; a
# sensor record without a flow keeps its own session id; only ids in the
# knowledge lists are stored (an invented or revoked one is refused and
# recorded); dionaea's CVE range is expanded; tactics come from ATT&CK.
#
# Usage: tests/elasticsearch/test_correlation_pipeline.sh
set -euo pipefail

ES_IMAGE="docker.elastic.co/elasticsearch/elasticsearch:9.6.0@sha256:af6b869f3145a0f58406a780a6a212e50f54ab52f7eee94b402790d45858cb17"

if ! command -v docker >/dev/null 2>&1; then
  echo "SKIP: docker is not installed"; exit 0
fi
if ! docker info >/dev/null 2>&1; then
  echo "SKIP: docker daemon is not reachable"; exit 0
fi
ci_retry="$(dirname "${BASH_SOURCE[0]}")/../../scripts/ci-retry.sh"
if ! "$ci_retry" --attempts 3 -- docker pull -q "$ES_IMAGE" >/dev/null 2>&1; then
  echo "SKIP: could not pull $ES_IMAGE (no network egress?)"; exit 0
fi

src_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
container="es-pipeline-test-$$"
tmp="$(mktemp -d)"
cleanup() {
  docker rm -f "$container" >/dev/null 2>&1 || true
  rm -rf "$tmp"
}
trap cleanup EXIT
fail() {
  echo "FAIL: $*" >&2; exit 1
}
pass() { echo "ok - $*"; }

# Same throwaway node as test_geoip_pipeline.sh (ephemeral port, no disk
# watermarks), plus path.repo: the setup script registers the snapshot repo.
docker run -d --name "$container" -p "127.0.0.1::9200" \
  -e discovery.type=single-node -e xpack.security.enabled=false \
  -e cluster.routing.allocation.disk.threshold_enabled=false \
  -e path.repo=/snapshots --tmpfs /snapshots \
  -e ES_JAVA_OPTS="-Xms512m -Xmx512m" \
  "$ES_IMAGE" >/dev/null
port="$(docker port "$container" 9200/tcp | head -n1 | sed 's/.*://')"
[ -n "$port" ] || fail "no host port published for $container"
es_url="http://127.0.0.1:${port}"
ready=0
for _ in $(seq 1 40); do
  if curl -fsS "$es_url/_cluster/health?wait_for_status=yellow&timeout=3s" >/dev/null 2>&1; then
    ready=1; break
  fi
  sleep 3
done
[ "$ready" -eq 1 ] || fail "Elasticsearch did not reach at least yellow at $es_url"

ELASTICSEARCH_URL="$es_url" ES_HOME_NET="198.51.100.1" PUBLIC_IP="198.51.100.1" HONEYPOT_RETENTION_DAYS=21 \
  sh "$src_root/arcane/home/honeypot-init/analysis/elasticsearch-setup.sh" >"$tmp/setup.log" 2>&1 ||
  {
    tail -5 "$tmp/setup.log" >&2
    fail "elasticsearch-setup.sh failed"
  }
pass "elasticsearch-setup.sh installs knowledge indices, enrich policies and both pipelines"

# #4336: the small Suricata types share one monthly index on the longer policy;
# alert, dns and tls stay daily. Both keep the declared mappings. The index of
# the 1st, daily before the change, moves to the longer policy on the next run.
index_facts() {
  curl -fsS "$es_url/$1?flat_settings=true" | python3 -c '
import json, sys
body = next(iter(json.load(sys.stdin).values()))
props = body["mappings"]["properties"]
alert = props["suricata"]["properties"]["eve"]["properties"]["alert"]["properties"]
print(body["settings"]["index.lifecycle.name"], body["settings"]["index.default_pipeline"],
      props["source"]["properties"]["ip"]["type"], alert["signature"]["fields"]["keyword"]["type"],
      "session" in props)'
}
for want in "suricata-v2-http-2026.12.01 suricata-60d" "suricata-v2-newtype-2026.12.01 suricata-60d" \
  "suricata-v2-alert-2026.12.01 suricata-7d" "suricata-v2-tls-2026.12.02 suricata-7d"; do
  index="${want% *}"
  curl -fsS -X PUT "$es_url/$index" >/dev/null
  got="$(index_facts "$index")"
  [ "$got" = "${want#* } geoip-honeypot ip keyword True" ] || fail "$index: got $got"
done
pass "small Suricata types are kept as whole months, large ones by the day"
curl -fsS -X PUT "$es_url/suricata-v2-http-2026.12.01/_settings" \
  -H 'Content-Type: application/json' -d '{"index.lifecycle.name":"suricata-7d"}' >/dev/null
ELASTICSEARCH_URL="$es_url" ES_HOME_NET="198.51.100.1" PUBLIC_IP="198.51.100.1" HONEYPOT_RETENTION_DAYS=21 \
  sh "$src_root/arcane/home/honeypot-init/analysis/elasticsearch-setup.sh" >"$tmp/setup2.log" 2>&1 || fail "second setup run failed"
[ "$(index_facts suricata-v2-http-2026.12.01 | cut -d' ' -f1)" = "suricata-60d" ] || fail "the index of the 1st kept the daily policy"
[ "$(index_facts suricata-v2-alert-2026.12.01 | cut -d' ' -f1)" = "suricata-7d" ] || fail "a daily alert index moved to the monthly policy"
pass "a second setup run moves only the monthly indices to the longer policy"

# A minimal knowledge set, shaped like upstream-knowledge-sync.py's rows.
cat >"$tmp/knowledge.ndjson" <<'JSON'
{"index":{"_index":"apiary-knowledge-attack-v1","_id":"technique:T1059"}}
{"kind":"technique","id":"T1059","name":"Command and Scripting Interpreter","own_name":"Command and Scripting Interpreter","domain":"enterprise-attack","subtechnique":false,"parent":"","tactic_ids":["TA0002"],"tactic_names":["Execution"],"current":true,"attack_version":"test"}
{"index":{"_index":"apiary-knowledge-attack-v1","_id":"technique:T1059.004"}}
{"kind":"technique","id":"T1059.004","name":"Command and Scripting Interpreter: Unix Shell","own_name":"Unix Shell","domain":"enterprise-attack","subtechnique":true,"parent":"T1059","tactic_ids":["TA0002"],"tactic_names":["Execution"],"current":true,"attack_version":"test"}
{"index":{"_index":"apiary-knowledge-attack-v1","_id":"technique:T1190"}}
{"kind":"technique","id":"T1190","name":"Exploit Public-Facing Application","own_name":"Exploit Public-Facing Application","domain":"enterprise-attack","subtechnique":false,"parent":"","tactic_ids":["TA0001"],"tactic_names":["Initial Access"],"current":true,"attack_version":"test"}
{"index":{"_index":"apiary-knowledge-attack-v1","_id":"technique:T1086"}}
{"kind":"technique","id":"T1086","name":"PowerShell","own_name":"PowerShell","domain":"enterprise-attack","subtechnique":false,"parent":"","tactic_ids":["TA0002"],"tactic_names":["Execution"],"revoked":true,"current":false,"attack_version":"test"}
{"index":{"_index":"apiary-knowledge-cve-v1","_id":"CVE-2021-44228"}}
{"id":"CVE-2021-44228","state":"PUBLISHED","valid":true,"kev":true,"cvelist_version":"test"}
{"index":{"_index":"apiary-knowledge-cve-v1","_id":"CVE-2017-0143"}}
{"id":"CVE-2017-0143","state":"PUBLISHED","valid":true,"kev":true,"cvelist_version":"test"}
{"index":{"_index":"apiary-knowledge-cve-v1","_id":"CVE-2017-0144"}}
{"id":"CVE-2017-0144","state":"PUBLISHED","valid":true,"kev":true,"cvelist_version":"test"}
{"index":{"_index":"apiary-knowledge-cve-v1","_id":"CVE-2017-0145"}}
{"id":"CVE-2017-0145","state":"PUBLISHED","valid":true,"kev":true,"cvelist_version":"test"}
{"index":{"_index":"apiary-knowledge-cve-v1","_id":"CVE-2099-0001"}}
{"id":"CVE-2099-0001","state":"REJECTED","valid":false,"kev":false,"cvelist_version":"test"}
JSON
curl -fsS -X POST "$es_url/_bulk?refresh=true" -H 'Content-Type: application/x-ndjson' --data-binary "@$tmp/knowledge.ndjson" | grep -q '"errors":false' ||
  fail "knowledge rows did not load"
for p in apiary-cve-v1 apiary-attack-v1; do
  curl -fsS -X POST "$es_url/_enrich/policy/$p/_execute?wait_for_completion=true" >/dev/null || fail "enrich policy $p did not execute"
done
pass "knowledge loaded and enrich policies executed"

cat >"$tmp/docs.json" <<'JSON'
{"docs": [
 {"_source": {"@timestamp": "2026-12-04T09:25:35.976Z", "portbridge": {"sensor": "portbridge", "event": "connect", "src_ip": "203.0.113.9", "src_port": 40030, "port": 1433, "proto": "tcp", "community_id": "1:x2OHHJXGWAi68vpBX6XMuih760c="}, "network": {"community_id": "1:x2OHHJXGWAi68vpBX6XMuih760c=", "transport": "tcp"}, "event": {"sensor": "portbridge"}}},
 {"_source": {"@timestamp": "2026-12-04T09:25:36.100Z", "honeypot": {"sensor": "cowrie", "session": "93061b463b77", "src_ip": "203.0.113.9", "src_port": 45188, "eventid": "cowrie.command.input", "input": "uname -a", "canonical_attck_techniques": ["T1059.004", "T9999", "T1086"], "wire_community_id": "1:x2OHHJXGWAi68vpBX6XMuih760c="}, "event": {"sensor": "cowrie"}}},
 {"_source": {"@timestamp": "2026-12-04T09:25:36.500Z", "suricata": {"eve": {"event_type": "alert", "src_ip": "203.0.113.9", "src_port": 40030, "dest_ip": "198.51.100.1", "dest_port": 1433, "proto": "TCP", "community_id": "1:x2OHHJXGWAi68vpBX6XMuih760c=", "alert": {"signature": "ET EXPLOIT Apache log4j RCE Attempt (CVE-2021-44228)", "metadata": {"cve": ["CVE_2021_44228", "CVE_2099_0001"], "mitre_technique_id": ["T1190"], "mitre_tactic_id": ["TA0040"]}}}}, "network": {"community_id": "1:x2OHHJXGWAi68vpBX6XMuih760c="}, "event": {"sensor": "suricata"}}},
 {"_source": {"@timestamp": "2026-12-04T09:30:00.000Z", "honeypot": {"sensor": "dionaea", "data": {"cve": "CVE-2017-0143..CVE-2017-0145"}}, "event": {"sensor": "dionaea"}}},
 {"_source": {"@timestamp": "2026-12-04T09:31:00.000Z", "honeypot": {"sensor": "conpot", "session_id": "3fd70101-252c-4fbe-876d-d08824ef086f"}, "event": {"sensor": "conpot"}}}
]}
JSON
curl -fsS -X POST "$es_url/_ingest/pipeline/geoip-honeypot/_simulate" -H 'Content-Type: application/json' --data-binary "@$tmp/docs.json" >"$tmp/out.json" ||
  fail "simulate failed"

python3 - "$tmp/out.json" <<'PY' || exit 1
import json, sys
docs = [d["doc"]["_source"] for d in json.load(open(sys.argv[1]))["docs"]]
def get(d, path):
    for k in path.split("."):
        d = d.get(k) if isinstance(d, dict) else None
    return d
def check(ok, label, detail=""):
    if not ok:
        print(f"FAIL: {label} {detail}", file=sys.stderr); sys.exit(1)
    print(f"ok - {label}")
pb, cowrie, suri, dionaea, conpot = docs
key = get(pb, "session.id")
check(isinstance(key, str) and key.startswith("f") and len(key) == 25, "a flow record gets the flow session key", str(key))
check(get(cowrie, "network.community_id") == "1:x2OHHJXGWAi68vpBX6XMuih760c=", "a sensor record takes portbridge's wire community_id")
check(get(cowrie, "session.id") == key and get(suri, "session.id") == key, "portbridge, cowrie and Suricata records of one flow share session.id", f"{get(cowrie, 'session.id')} {get(suri, 'session.id')}")
check(get(cowrie, "honeypot.session") == "93061b463b77", "the sensor's own session id is kept")
check(get(conpot, "session.id") == "3fd70101-252c-4fbe-876d-d08824ef086f", "a record without a flow keeps the sensor's own session id")
check(get(cowrie, "threat.technique.id") == ["T1059"] and get(cowrie, "threat.technique.subtechnique.id") == ["T1059.004"], "a sub-technique is stored under its parent", json.dumps(get(cowrie, "threat")))
check(sorted(get(cowrie, "apiary.enrichment.rejected_attck") or []) == ["T1086", "T9999"], "invented and revoked technique ids are refused and recorded", str(get(cowrie, "apiary.enrichment.rejected_attck")))
check(get(suri, "vulnerability.id") == ["CVE-2021-44228"], "only CVE ids in the list are stored", str(get(suri, "vulnerability.id")))
check(get(suri, "apiary.enrichment.rejected_cve") == ["CVE-2099-0001"], "a rejected CVE record does not validate", str(get(suri, "apiary.enrichment.rejected_cve")))
check(get(suri, "threat.tactic.id") == ["TA0001"], "tactics come from ATT&CK, not from the rule's metadata", str(get(suri, "threat.tactic.id")))
check(get(dionaea, "vulnerability.id") == ["CVE-2017-0143", "CVE-2017-0144", "CVE-2017-0145"], "dionaea's CVE range is expanded", str(get(dionaea, "vulnerability.id")))
check(get(cowrie, "apiary.enrichment.attack_version") == "test" and get(suri, "apiary.enrichment.cvelist_version") == "test", "the knowledge versions are recorded on the document")
check(all(get(d, "apiary.enrichment.schema") == 1 for d in docs), "every record carries the pipeline schema marker")
check(all("_apiary_tmp" not in d for d in docs), "no working fields are left behind")
PY
# #5521: an answer past its expiry is never taken for a current one. A warning
# stays on the event, marked outdated and dated, apart from everything that
# counts current ones; an outdated "clean" says nothing any more.
rep_row() { # source, last octet, verdict, expires_at or ""
  printf '{"index":{"_index":"apiary-knowledge-reputation-v1","_id":"%s:203.0.113.%s"}}\n' "$1" "$2"
  printf '{"source":"%s","indicator":"203.0.113.%s","indicator_type":"ip","found":true,"verdict":"%s","looked_up_at":"2020-01-01T00:00:00Z"%s}\n' \
    "$1" "$2" "$3" "${4:+,\"expires_at\":\"$4\"}"
}
past=2020-01-02T00:00:00Z later=2099-01-01T00:00:00Z
{
  rep_row abuseipdb 9 malicious $past
  rep_row greynoise 9 suspicious $later
  rep_row internetdb 9 benign ""
  rep_row otx 10 benign $past
  rep_row virustotal 10 malicious $past
  rep_row greynoise 11 benign $later
  rep_row virustotal 11 suspicious $past
  rep_row otx 12 benign $past
} >"$tmp/reputation.ndjson"
curl -fsS -X POST "$es_url/_bulk?refresh=true" -H 'Content-Type: application/x-ndjson' --data-binary "@$tmp/reputation.ndjson" | grep -q '"errors":false' ||
  fail "reputation rows did not load"
curl -fsS "$es_url/_ingest/pipeline/apiary-reputation-enrich" |
  python3 -c 'import json,sys; print("\n".join(sorted({p["enrich"]["policy_name"] for p in json.load(sys.stdin)["apiary-reputation-enrich"]["processors"] if "enrich" in p})))' >"$tmp/policies"
while read -r p; do
  curl -fsS -X POST "$es_url/_enrich/policy/$p/_execute?wait_for_completion=true" >/dev/null || fail "enrich policy $p did not execute"
done <"$tmp/policies"
# Real events through the event template and its pipelines: a field the
# template refuses or maps as text would not show in a simulation.
for n in 9 10 11 12; do
  curl -fsS -X POST "$es_url/honeypot-v2-reptest/_doc?refresh=true" -H 'Content-Type: application/json' \
    -d "{\"@timestamp\": \"2026-12-04T10:00:00Z\", \"honeypot\": {\"sensor\": \"cowrie\", \"src_ip\": \"203.0.113.$n\"}}" >/dev/null ||
    fail "event $n was not stored"
done
curl -fsS "$es_url/honeypot-v2-reptest/_search?size=20" >"$tmp/rep.json"
: >"$tmp/queries"
for q in apiary.reputation.level:malicious apiary.reputation.level:benign apiary.reputation.outdated.level:malicious \
  threat.enrichments.feed.verdict:malicious threat.enrichments.feed.state:outdated; do
  curl -fsS "$es_url/honeypot-v2-reptest/_search?size=20" -H 'Content-Type: application/json' \
    -d "{\"query\": {\"term\": {\"${q%:*}\": \"${q#*:}\"}}}" |
    python3 -c 'import json,sys; print(sys.argv[1], ",".join(sorted(h["_source"]["honeypot"]["src_ip"].split(".")[-1] for h in json.load(sys.stdin)["hits"]["hits"])))' "$q" >>"$tmp/queries"
done
python3 - "$tmp/rep.json" "$tmp/queries" <<'PY' || exit 1
import json, sys
docs = {h["_source"]["honeypot"]["src_ip"].split(".")[-1]: h["_source"] for h in json.load(open(sys.argv[1]))["hits"]["hits"]}
found = dict((line.split(" ") + [""])[:2] for line in open(sys.argv[2]).read().splitlines())
def check(ok, label, detail=""):
    if not ok:
        print(f"FAIL: {label} {detail}", file=sys.stderr); sys.exit(1)
    print(f"ok - {label}")
rep = {n: d.get("apiary", {}).get("reputation") for n, d in docs.items()}
entries = {n: {e["feed"]["name"]: e["feed"] for e in d.get("threat", {}).get("enrichments", [])} for n, d in docs.items()}
check(all(r.pop("judged_at", None) for r in rep.values() if r), "every tagged event says when it was judged")
past = {"level": "malicious", "sources": ["abuseipdb"], "count": 1}
check(rep["9"] == {"level": "suspicious", "sources": ["greynoise", "internetdb"], "count": 2, "outdated": past}, "current answers alone make the level; an outdated warning stands apart", str(rep["9"]))
old = entries["9"]["abuseipdb"]
check(old.get("state") == "outdated" and old.get("outdated_verdict") == "malicious" and "verdict" not in old and old.get("expires_at") == "2020-01-02T00:00:00Z" and old.get("looked_up_at"), "the outdated warning says so and carries its dates", str(old))
check(entries["9"]["greynoise"]["verdict"] == "suspicious" and "state" not in entries["9"]["greynoise"], "a current answer is as it was", str(entries["9"]["greynoise"]))
check(rep["10"] == {"outdated": {"level": "malicious", "sources": ["virustotal"], "count": 1}}, "an event with only an outdated warning reads neither as warned now nor as clean", str(rep["10"]))
check(list(entries["10"]) == ["virustotal"], "an outdated clean answer is left out", str(entries["10"]))
check(rep["11"] == {"sources": ["greynoise"], "count": 1, "outdated": {"level": "suspicious", "sources": ["virustotal"], "count": 1}}, "a current clean answer does not call an event clean over an outdated warning", str(rep["11"]))
check(rep["12"] is None and not entries["12"], "only an outdated clean answer: no tag", str(rep["12"]))
check(all("_apiary_rep" not in d for d in docs.values()), "no working fields are left behind")
check(found["apiary.reputation.level:malicious"] == "", "a count of current malicious events takes none of these", found["apiary.reputation.level:malicious"])
check(found["apiary.reputation.level:benign"] == "", "none of these is counted as clean", found["apiary.reputation.level:benign"])
check(found["threat.enrichments.feed.verdict:malicious"] == "", "no current verdict field holds an outdated warning", found["threat.enrichments.feed.verdict:malicious"])
check(found["apiary.reputation.outdated.level:malicious"] == "10,9", "outdated warnings are found in their own field", found["apiary.reputation.outdated.level:malicious"])
check(found["threat.enrichments.feed.state:outdated"] == "10,11,9", "and by their mark", found["threat.enrichments.feed.state:outdated"])
PY
curl -fsS "$es_url/honeypot-v2-reptest/_mapping/field/apiary.reputation.outdated.level,threat.enrichments.feed.state,threat.enrichments.feed.outdated_verdict,threat.enrichments.feed.expires_at" |
  python3 -c '
import json, sys
types = {name: next(iter(f["mapping"].values()))["type"] for index in json.load(sys.stdin).values() for name, f in index["mappings"].items()}
want = {"apiary.reputation.outdated.level": "keyword", "threat.enrichments.feed.state": "keyword", "threat.enrichments.feed.outdated_verdict": "keyword", "threat.enrichments.feed.expires_at": "date"}
sys.exit(0 if types == want else f"FAIL: field types {types}")' || fail "the new fields are not mapped by the template"
pass "the template maps the new fields"

# A worker's update runs a stored event through the default pipeline again. What
# the event was told stays, also when the answer has run out meanwhile.
soon="$(python3 -c 'import datetime as d; print((d.datetime.now(d.UTC) + d.timedelta(seconds=8)).strftime("%Y-%m-%dT%H:%M:%SZ"))')"
reload_rows() { # expires_at of the one answer
  rep_row abuseipdb 13 malicious "$1" |
    curl -fsS -X POST "$es_url/_bulk?refresh=true" -H 'Content-Type: application/x-ndjson' --data-binary @- | grep -q '"errors":false' ||
    fail "reputation row did not load"
  while read -r p; do
    curl -fsS -X POST "$es_url/_enrich/policy/$p/_execute?wait_for_completion=true" >/dev/null || fail "enrich policy $p did not execute"
  done <"$tmp/policies"
}
event13() { curl -fsS "$es_url/honeypot-v2-reptest/_search?q=source.ip:%22203.0.113.13%22" |
  python3 -c 'import json,sys; s=json.load(sys.stdin)["hits"]["hits"][0]["_source"]; print(json.dumps([s["threat"]["enrichments"], s["apiary"]["reputation"]], sort_keys=True))'; }
reload_rows "$soon"
curl -fsS -X POST "$es_url/honeypot-v2-reptest/_doc?refresh=true" -H 'Content-Type: application/json' \
  -d '{"@timestamp": "2026-12-04T10:00:00Z", "honeypot": {"sensor": "cowrie", "src_ip": "203.0.113.13"}}' >/dev/null || fail "event 13 was not stored"
first="$(event13)"
grep -q '"level": "malicious"' <<<"$first" && ! grep -q outdated <<<"$first" || fail "event 13 was not tagged as current: $first"
sleep 10
curl -fsS -X POST "$es_url/honeypot-v2-reptest/_update_by_query?refresh=true&conflicts=proceed" -H 'Content-Type: application/json' \
  -d '{"query": {"term": {"source.ip": "203.0.113.13"}}, "script": {"source": "ctx._source.source.as = [\"type\": \"scanner\"]"}}' |
  grep -q '"updated":1' || fail "event 13 was not updated"
again="$(event13)"
[[ "$again" == "$first" ]] || fail "a later update changed the tags of a stored event: $again (were $first)"
pass "a later update of a stored event keeps its answers as they were judged"
# #5655: an event keeps what was known when it was stored. Rows of the lists
# come and go; a later update must not change what an event carries, a new event
# gets the lists of today, and only a call that names the re-judging recomputes.
apply_lists() {
  while read -r p; do
    curl -fsS -X POST "$es_url/_enrich/policy/$p/_execute?wait_for_completion=true" >/dev/null || fail "enrich policy $p did not execute"
  done <"$tmp/policies"
}
list_rows() { # ndjson on stdin
  curl -fsS -X POST "$es_url/_bulk?refresh=true" -H 'Content-Type: application/x-ndjson' --data-binary @- | grep -q '"errors":false' ||
    fail "reputation rows did not load"
  apply_lists
}
delist() { # last octet
  curl -fsS -X DELETE "$es_url/apiary-knowledge-reputation-v1/_doc/abuseipdb:203.0.113.$1?refresh=true" >/dev/null || fail "row $1 was not removed"
  apply_lists
}
store() { # name, fields of honeypot, further top-level fields
  curl -fsS -X POST "$es_url/honeypot-v2-reptest/_doc?refresh=true" -H 'Content-Type: application/json' \
    -d "{\"@timestamp\": \"2026-12-04T10:00:00Z\", \"honeypot\": {\"sensor\": \"cowrie\", \"session\": \"$1\", $2}${3:+, $3}}" >/dev/null ||
    fail "event $1 was not stored"
}
hit() { # name: "<backing index> <id>"
  curl -fsS "$es_url/honeypot-v2-reptest/_search" -H 'Content-Type: application/json' -d "{\"query\": {\"term\": {\"session.id\": \"$1\"}}}" |
    python3 -c 'import json,sys; h=json.load(sys.stdin)["hits"]["hits"][0]; print(h["_index"], h["_id"])'
}
tags() { # name: everything the reputation pipeline writes
  curl -fsS "$es_url/honeypot-v2-reptest/_search" -H 'Content-Type: application/json' -d "{\"query\": {\"term\": {\"session.id\": \"$1\"}}}" |
    python3 -c '
import json, sys
s = json.load(sys.stdin)["hits"]["hits"][0]["_source"]
print(json.dumps([s.get("threat", {}).get("enrichments"), s.get("apiary", {}).get("reputation")], sort_keys=True))'
}
warned() { # name, last octet: tagged as malicious for exactly that address
  tags "$1" | python3 -c '
import json, sys
entries, roll = json.load(sys.stdin)
ok = roll and roll.get("level") == "malicious" and [e["matched"]["atomic"] for e in entries] == [sys.argv[1]]
sys.exit(0 if ok else 1)' "203.0.113.$2"
}
untagged() { [ "$(tags "$1")" = "[null, null]" ]; }
update_events() { # name, extra query string
  curl -fsS -X POST "$es_url/honeypot-v2-reptest/_update_by_query?refresh=true${2:-}" -H 'Content-Type: application/json' \
    -d "{\"query\": {\"term\": {\"session.id\": \"$1\"}}, \"script\": {\"source\": \"ctx._source.source.as = ['type': 'scanner']\"}}" |
    grep -q '"updated":1,' || fail "event $1 was not updated"
}

{ rep_row abuseipdb 20 malicious $later; rep_row abuseipdb 22 malicious $later; rep_row abuseipdb 23 malicious $later; } | list_rows
store left '"src_ip": "203.0.113.20"'
store late '"src_ip": "203.0.113.21"'
store relay '"src_ip": "198.51.100.1"'
store both '"src_ip": "203.0.113.23", "cve": "CVE-2021-44228", "canonical_attck_techniques": ["T1190"]'
warned left 20 && warned both 23 || fail "listed addresses were not tagged"
untagged late && untagged relay || fail "an unlisted address was tagged"
before_left="$(tags left)" before_both="$(tags both)"

delist 20
delist 23
rep_row abuseipdb 21 malicious $later | list_rows
for n in left late both; do update_events "$n"; done
[ "$(tags left)" = "$before_left" ] || fail "an update removed or changed the tags of an address that left the list: $(tags left)"
[ "$(tags both)" = "$before_both" ] || fail "an update changed the tags beside CVE and ATT&CK ids: $(tags both)"
untagged late || fail "an update tagged an event with a list entry younger than the event: $(tags late)"
curl -fsS "$es_url/honeypot-v2-reptest/_search" -H 'Content-Type: application/json' -d '{"query": {"term": {"session.id": "both"}}}' |
  grep -q '"CVE-2021-44228"' || fail "the CVE id went missing on the update"
read -r index id <<<"$(hit left)"
curl -fsS -X POST "$es_url/$index/_update/$id?refresh=true" -H 'Content-Type: application/json' \
  -d '{"doc": {"source": {"as": {"type": "hosting"}}}}' | grep -q '"result":"updated"' || fail "event left was not updated by id"
[ "$(tags left)" = "$before_left" ] || fail "an _update by id changed the tags: $(tags left)"
pass "an update leaves the reputation tags as they were, beside the other ids"

store new-left '"src_ip": "203.0.113.20"'
store new-late '"src_ip": "203.0.113.21"'
untagged new-left && warned new-late 21 || fail "a new event did not get the lists of today"
pass "a new event gets the lists of today"

# The visitor behind a relay is written by a later update: its first judgement.
# The attribution loop writes it in a _bulk update, which runs no pipeline; the
# next run of the default pipeline judges it.
read -r index id <<<"$(hit relay)"
printf '{"update":{"_index":"%s","_id":"%s"}}\n{"doc":{"source":{"ip":"203.0.113.22"},"network":{"relay_ip":"198.51.100.1"}}}\n' "$index" "$id" |
  curl -fsS -X POST "$es_url/_bulk?refresh=true" -H 'Content-Type: application/x-ndjson' --data-binary @- | grep -q '"errors":false' ||
  fail "the relayed event was not updated"
untagged relay || fail "a _bulk update ran the pipeline: $(tags relay)"
update_events relay
warned relay 22 || fail "an address written by an update was not judged: $(tags relay)"
delist 22
before_relay="$(tags relay)"
update_events relay
[ "$(tags relay)" = "$before_relay" ] || fail "the next update changed the relayed event's tags"
pass "an address that an update writes is judged once, then kept"

# Stored before this rule: it has the schema marker and no list. An update adds
# nothing and takes nothing, whether it was tagged then or not.
rep_row abuseipdb 25 malicious $later | list_rows
old_event='"apiary": {"enrichment": {"schema": 1}}'
stored="$(curl -sS -X POST "$es_url/honeypot-v2-reptest/_bulk?refresh=true&pipeline=_none" -H 'Content-Type: application/x-ndjson' --data-binary @- <<JSON
{"create":{}}
{"@timestamp": "2026-12-04T10:00:00Z", "session": {"id": "old-plain"}, "source": {"ip": "203.0.113.25"}, "honeypot": {"sensor": "cowrie", "src_ip": "203.0.113.25", "session": "old-plain"}, $old_event}
{"create":{}}
{"@timestamp": "2026-12-04T10:00:00Z", "session": {"id": "old-tagged"}, "source": {"ip": "203.0.113.26"}, "honeypot": {"sensor": "cowrie", "src_ip": "203.0.113.26", "session": "old-tagged"}, "apiary": {"enrichment": {"schema": 1}, "reputation": {"level": "suspicious", "sources": ["old"], "count": 1}}}
JSON
)"
grep -q '"errors":false' <<<"$stored" || fail "old events were not stored: $stored"
before_old="$(tags old-tagged)"
update_events old-plain
update_events old-tagged
untagged old-plain || fail "an update tagged an event stored before the rule: $(tags old-plain)"
[ "$(tags old-tagged)" = "$before_old" ] || fail "an update changed an event tagged before the rule: $(tags old-tagged)"
pass "an event stored before the rule stays as it is"

update_events left "&pipeline=geoip-honeypot"
[ "$(tags left)" = "$before_left" ] || fail "a backfill through geoip-honeypot changed the tags"
for n in left late; do update_events "$n" "&pipeline=apiary-reputation-rejudge"; done
untagged left && warned late 21 || fail "re-judging did not recompute: $(tags left) $(tags late)"
curl -fsS "$es_url/honeypot-v2-reptest/_search" -H 'Content-Type: application/json' -d '{"query": {"term": {"session.id": "left"}}}' |
  grep -q '_apiary' && fail "a working field stayed on a re-judged event"
pass "only a call that names apiary-reputation-rejudge recomputes"

# An expiry the pipeline cannot read is not a current one.
rep_row abuseipdb 24 malicious 2099-01-01 | list_rows
store unreadable '"src_ip": "203.0.113.24"'
tags unreadable | grep -q '"state": "outdated"' && ! tags unreadable | grep -q '"verdict": "malicious"' ||
  fail "an answer with an unreadable expiry counted as current: $(tags unreadable)"
pass "an unreadable expiry counts as past"
echo
echo "all correlation pipeline tests passed"
