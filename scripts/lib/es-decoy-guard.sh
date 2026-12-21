# --- es decoy guard (#4012) ---
# es_refuse_decoy <es-url> [command prefix...]
# Exits 2 when <es-url> answers as the multipot decoy (Elasticsearch 7.17.9,
# cluster nexusai-logging-prod), never the real cluster. The real cluster is only
# reached on the apiary-es overlay, https://elasticsearch:9200, with credentials
# (docs/elasticsearch-security.md). The probe sends no credentials, so a secured
# cluster answers 401 and passes. The optional prefix runs curl from the same
# place the tool's own requests run (ES_EXEC). Copy kept identical in every script
# that takes an ES URL (scripts/tests/test_4012_es_decoy_guard.py).
es_refuse_decoy() {
  local url="$1"; shift
  local banner scheme rest hostport
  scheme="${url%%://*}"
  rest="${url#*://}"
  rest="${rest##*@}"
  hostport="${rest%%/*}"             # no userinfo in the probe or the message
  [ "$scheme" = "http" ] || return 0 # the decoy is plain HTTP; the real cluster and its shim are https
  banner="$("$@" curl -sS -m 5 "http://${hostport}/" 2>/dev/null || true)"
  if printf '%s' "$banner" | grep -Eq '"cluster_name" *: *"nexusai-logging-prod"|"number" *: *"7\.17\.9"'; then
    echo "refusing ${hostport}: it answers as Elasticsearch 7.17.9, cluster 'nexusai-logging-prod', which is the multipot decoy (#4012), not the real cluster. The real cluster is only reached on the apiary-es overlay, https://elasticsearch:9200, with credentials (docs/elasticsearch-security.md)." >&2
    exit 2
  fi
}
# --- end es decoy guard ---
