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
# #5521: a lookup answer past its expiry is not put on a new event, whatever it
# says. A feed row and an answer without an expiry are unchanged.
cat >"$tmp/reputation.ndjson" <<'JSON'
{"index":{"_index":"apiary-knowledge-reputation-v1","_id":"abuseipdb:203.0.113.9"}}
{"source":"abuseipdb","indicator":"203.0.113.9","indicator_type":"ip","found":true,"verdict":"malicious","looked_up_at":"2020-01-01T00:00:00Z","expires_at":"2020-01-02T00:00:00Z"}
{"index":{"_index":"apiary-knowledge-reputation-v1","_id":"greynoise:203.0.113.9"}}
{"source":"greynoise","indicator":"203.0.113.9","indicator_type":"ip","found":true,"verdict":"suspicious","looked_up_at":"2020-01-01T00:00:00Z","expires_at":"2099-01-01T00:00:00Z"}
{"index":{"_index":"apiary-knowledge-reputation-v1","_id":"internetdb:203.0.113.9"}}
{"source":"internetdb","indicator":"203.0.113.9","indicator_type":"ip","found":true,"verdict":"benign","looked_up_at":"2020-01-01T00:00:00Z"}
{"index":{"_index":"apiary-knowledge-reputation-v1","_id":"otx:203.0.113.10"}}
{"source":"otx","indicator":"203.0.113.10","indicator_type":"ip","found":true,"verdict":"benign","looked_up_at":"2020-01-01T00:00:00Z","expires_at":"2020-01-02T00:00:00Z"}
{"index":{"_index":"apiary-knowledge-reputation-v1","_id":"virustotal:203.0.113.10"}}
{"source":"virustotal","indicator":"203.0.113.10","indicator_type":"ip","found":true,"verdict":"malicious","looked_up_at":"2020-01-01T00:00:00Z","expires_at":"2020-01-02T00:00:00Z"}
JSON
curl -fsS -X POST "$es_url/_bulk?refresh=true" -H 'Content-Type: application/x-ndjson' --data-binary "@$tmp/reputation.ndjson" | grep -q '"errors":false' ||
  fail "reputation rows did not load"
curl -fsS "$es_url/_ingest/pipeline/apiary-reputation-enrich" |
  python3 -c 'import json,sys; print("\n".join(sorted({p["enrich"]["policy_name"] for p in json.load(sys.stdin)["apiary-reputation-enrich"]["processors"] if "enrich" in p})))' >"$tmp/policies"
while read -r p; do
  curl -fsS -X POST "$es_url/_enrich/policy/$p/_execute?wait_for_completion=true" >/dev/null || fail "enrich policy $p did not execute"
done <"$tmp/policies"
curl -fsS -X POST "$es_url/_ingest/pipeline/apiary-reputation-enrich/_simulate" -H 'Content-Type: application/json' \
  -d '{"docs": [{"_source": {"source": {"ip": "203.0.113.9"}}}, {"_source": {"source": {"ip": "203.0.113.10"}}}]}' >"$tmp/rep.json" ||
  fail "reputation simulate failed"
python3 - "$tmp/rep.json" <<'PY' || exit 1
import json, sys
docs = [d["doc"]["_source"] for d in json.load(open(sys.argv[1]))["docs"]]
def check(ok, label, detail=""):
    if not ok:
        print(f"FAIL: {label} {detail}", file=sys.stderr); sys.exit(1)
    print(f"ok - {label}")
mixed, old = docs
names = sorted(e["feed"]["name"] for e in mixed.get("threat", {}).get("enrichments", []))
check(names == ["greynoise", "internetdb"], "only answers that are not past their expiry are tagged", str(names))
check(mixed["apiary"]["reputation"] == {"level": "suspicious", "sources": ["greynoise", "internetdb"], "count": 2}, "an expired answer gives no level", str(mixed.get("apiary")))
check("threat" not in old and "reputation" not in old.get("apiary", {}), "an event with only expired answers gets no tag", json.dumps(old))
check(all("_apiary_rep" not in d for d in docs), "no working fields are left behind")
PY
echo
echo "all correlation pipeline tests passed"
