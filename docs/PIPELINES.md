# Data pipelines

[← back to README](../README.md) · [Architecture](ARCHITECTURE.md) · [Network](NETWORK.md) · [Storage](STORAGE.md)

How a byte that arrives at the VPS becomes a row an analyst clicks on.
Four pipeline families run end to end: **event ingestion**, **derived
intelligence** (the workers), **payload analysis**, and **analysis-request
spools** (the workbench's detonation/static routes). Each section below is
the live shape as of the dashboard cutover (#1628, 2026-08-22).

The one-paragraph version:

> Sensors write append-only JSON under `/opt/stacks/apiary/logs/`. The
> ingest-time enrichment worker joins tunnel-attributed events to real
> attacker IPs via the portbridge connection log; Filebeat tails the result
> into Elasticsearch, where one shared ingest pipeline normalizes and
> enriches every document. Seven worker loops then aggregate raw events into
> durable entities (attackers, clusters, campaigns, anomaly scores,
> inventory, derived overview/map/attack rollups). The dashboard reads only
> Elasticsearch for history, keeps a
> small bounded live tail for suricata/portbridge, and serves it all through
> server functions with a 15s shared cache.

```mermaid
flowchart LR
  subgraph sensors["Sensors (each its own stack + network)"]
    direction TB
    s1["cowrie · dionaea · conpot ×6"]
    s2["dnp3 · dicompot · dns · citrix<br/>cisco-asa · rdp · endlessh"]
    s3["http · api · multipot · mailoney<br/>beelzebub · hellpot · elasticpot<br/>galah · sentrypeer · tanner"]
  end

  logs[("logs/&lt;sensor&gt;/*.json")]

  subgraph vpsSide["VPS-originated evidence"]
    eve[("suricata eve.json")]
    pcap[("rotating PCAP")]
    connlog[("portbridge conn-log")]
  end

  enrich["ip-enrichment join<br/>(backend-worker-enrichment,<br/>networkless)"]
  enriched[("logs/enriched/*.json")]
  fb["Filebeat"]

  subgraph es["Elasticsearch (honeypot-elk)"]
    pipe["ingest pipeline geoip-honeypot<br/>(normalize → fingerprints → GeoIP → classify)"]
    rawIx[("honeypot-v2-*<br/>suricata-v2-*<br/>portbridge-v2-*")]
    dlq[("dead-letter-honeypot")]
  end

  subgraph workers["Worker loops (dashboard stack + own stacks)"]
    w1["attacker-identity<br/>→ attackers-v1"]
    w2["correlator<br/>→ campaigns-v1,<br/>attacker-clusters-v1"]
    w3["agent-intrusion<br/>→ agent-intrusion-campaigns"]
    w4["ml / llm scoring<br/>→ anomaly scores + acks"]
    w5["inventory + es-importer<br/>→ payload/report indices"]
  end

  dash["Dashboard tier<br/>apiary-dashboard ⇄ backend-service"]

  s1 & s2 & s3 --> logs
  logs -->|"tunnel-blind sensors: via_port join"| enrich
  logs -->|"PROXY-attributed sensors: watched for canonical promotion only"| enrich
  connlog --> enrich
  enrich --> enriched
  logs -->|"not watched: already PROXY-attributed or adapter-written"| fb
  enriched -->|"tailed instead of raw — not shipped twice"| fb
  eve --> fb
  connlog --> fb
  fb --> pipe --> rawIx
  fb -.->|"undecodable"| dlq
  pcap --> arkime["pcap-sync → Arkime"]

  rawIx --> workers --> dash
  rawIx --> dash
```

---

## 1. Event ingestion

### 1a. Write path: sensor log → index

Every sensor writes flat JSON lines to its own directory under the host
`logs/` tree (layout in [STORAGE.md](STORAGE.md#host-tree)). Two things
consume those files, never each other:

1. **Filebeat** ships everything durable into Elasticsearch with
   restart-safe registry offsets.
2. **The enrichment worker** rewrites watched sensors' files into
   `logs/enriched/` before Filebeat sees them. That watch list began as
   the five sensor families of #37/#38 (cowrie, dionaea, the conpot
   personas, dns-honeypot, cisco-asa-honeypot) and has grown to 17 named
   sources plus every conpot persona discovered on disk (six live,
   2026-08-27) — 23 sources in all. The list is
   `discover_sources` in
   `backend-service/src/ip_enrichment/mod.rs`;

Which sensors the worker watches, and whether their files need rewriting
at all, follows one question per sensor: **does the sensor see the
attacker's real IP?**

| Group | Sensors | Why | Fix |
|---|---|---|---|
| PROXY-aware | http, api-honeypot, multipot, dnp3, dicompot, citrix, rdp, endlessh, cisco-asa (WebVPN side), sonicwall-sma, conpot (its TCP personas — every one of the six sets `CONPOT_PROXY_PROTOCOL=1` and portbridge carries the `pp` flag on their TCP rules), galah (proxied door, XFF), hellpot (proxied door, XFF), tanner (behind snare, XFF) | the VPS-side portbridge (`vps/portbridge`) speaks HAProxy PROXY v1, or Traefik sets XFF in-band | none for the PROXY-v1 sensors; for the XFF ones the worker sets `src_ip` from the forwarded chain (#1891, #1908, #4997), because the sensor itself only logs the tunnel peer. Five of the former (multipot, http-honeypot, citrix-honeypot, rdp-honeypot, sonicwall-sma-honeypot) are watched anyway, solely so canonical-field promotion (#1217) runs on their lines |
| Tunnel-blind (joined) | cowrie, dionaea + its incident variant (#623), conpot's UDP personas only (SNMP 161, BACnet 47808, IPMI 623 — PROXY v1 has no UDP form, so those three listeners get no prefix), dns-honeypot, cisco-asa (IKE side), elasticpot, mailoney, hellpot (raw door), beelzebub, sentrypeer, galah (raw door) | raw TCP relay; the log records the WireGuard peer (`10.8.0.1`, the VPS-side tunnel address) | `via_port` join against the portbridge connection log — the generic join for flat `src_ip`/`src_port` shapes (cowrie, dionaea, the conpot personas, dns-honeypot, cisco-asa IKE, elasticpot, mailoney); bespoke join paths for the rest (dionaea-incident's nested rewrite; beelzebub and sentrypeer derive their own address field, then join; hellpot and galah's raw door is joined and adjudicated against their forwarded-header claim) |

The join runs **at ingest time, not read time** (#37/#38): the networkless
`backend-worker-enrichment` container reads both files off disk and writes
an already-correct copy to `logs/enriched/*.json`. Filebeat tails the
enriched path for every watched sensor — nothing is shipped twice. A
portbridge dial must **precede** the flow it explains for the join to fire;
where no candidate survives that ordering test, the record honestly stays
tunnel-attributed (surfaced dashboard-wide as `unattributed_24h`, #1723).
An unattributed flow is honest; a wrong attacker is not. Since #3573 the join
answers only within a few seconds of the connection's start and refuses when
two clients fit; every tunnel event carries `honeypot.tunnel_attribution`
(`portbridge` / `ambiguous` / `unmatched`) and attributed ones keep the
observed peer in `honeypot.fleet_peer`. Rule, failure history and the
backfill runbook: [TUNNEL-ATTRIBUTION.md](TUNNEL-ATTRIBUTION.md).

### 1b. Enrichment: the `geoip-honeypot` ingest pipeline

One ES ingest pipeline (`index.default_pipeline` on all three index
families) processes every document. Each processor is
`ignore_failure: true`; enrichment failure never blocks indexing.

Order (1:1 with `arcane/home/honeypot-init/analysis/elasticsearch-setup.sh`):

1. Main normalization script — promotes heterogeneous sensor fields into
   the flattened `honeypot.*` map (sensor, ips/ports, protocol, user,
   command line, url path, sha256, category, persona)
2. Fingerprint promotion (#1970) — collapses each document's correlation
   identity into one typed `fingerprint.kind` / `fingerprint.value` pair
   on all three index families: honeypot docs follow events.rs'
   `pivots_from_source` precedence exactly (canonical_fingerprint(+kind),
   hassh → HASSH, fingerprint → SSH pubkey, client → client banner,
   user_agent → User-Agent), Suricata TLS promotes JA4 over JA3.hash,
   suricata HTTP keeps the User-Agent kind alive, portbridge carries the
   p0f OS guess. Stripped/empty sources write nothing — no empty-string
   pollution — so ES-side terms aggs reproduce what the dashboard's
   read-time classification produced without the dashboard running.
3. Traefik wire-tuple `community_id` (#1765) — hashes the tuple the request
   was actually accepted on (`ClientAddr` → VPS address/entrypoint port), not
   the client Traefik resolved after forwarded-header trust, so a Traefik
   record and huginn's sidecar observation of the same TLS connection share
   a key
4. Sensor wire flow key (#4075) — a sensor behind portbridge sees the tunnel,
   so `backend-worker-enrichment` copies portbridge's own `community_id` for
   the connection (client address and port to the public address and port)
   into `honeypot.wire_community_id`; this step makes it the document's
   `network.community_id`
5. Generic `community_id` (#1742) — derives the key for any record that has a
   5-tuple but none of its own (Zeek's ~20 protocol logs carry `uid`; only
   `conn.log` carries `community_id`), seed 0 to match `suricata.yaml`
5–7. GeoIP on suricata src/dst fields (`ignore_missing` no-ops elsewhere)
8–11. GeoIP on honeypot/portbridge src fields
12. Dionaea incident hash extraction (plain scan, no regex)
13. Network-type classification from ASN org (scanner/cloud/hosting)
14. Log4Shell deobfuscation flag (bounded depth/length)
15. Session key (#4075) — see 1b.1
16. `apiary-threat-enrich` (#4076) — see 1b.2

No processor makes a network call — GeoIP reads local `.mmdb` files, and the
CVE / ATT&CK lookups read local enrich indices.

#### 1b.1 Session key and flow key (#4075)

Every telemetry family carries two correlation fields:

| Field | What it is |
|---|---|
| `network.community_id` | the flow (Community ID v1, seed 0). Suricata, Zeek, huginn, portbridge and Arkime compute it from the wire; Traefik from its wire tuple; sensors get portbridge's key through the tunnel join (`honeypot.wire_community_id`) or, for sensors that log the client's real address and port, through portbridge's dial from that address and port |
| `session.id` | the session key: `f` + 24 hex of SHA-256(`community_id`\|UTC date of `@timestamp`), the same on every family's record of one connection on one day. A community_id alone is not a session (a fixed-port scanner reused one tuple 318 times in a week). A record without a flow falls back to the sensor's own id (`honeypot.session`, `honeypot.session_id`) |

The sensor's own id stays where it was (`honeypot.session`), and the session
page expands it to the flow keys its records carry, so `/sessions/<cowrie id>`
and `/sessions/<f…>` both show the sensor, IDS, Zeek, huginn, portbridge and
Traefik records of the connection, with Arkime and PCAP links per flow
(`/api/v1/sessions/{id}` `keys` and `flows`). Indicator pages
(`/api/v1/ioc/{kind}/{value}`) count and list sessions by `session.id`, which
is what makes a fingerprint seen only by Suricata or a session-less sensor list
its sessions. The `fingerprint` kind also reads `fingerprint.value` of the
non-sensor families (JA3/JA4/HASSH the IDS saw; p0f labels excluded).

Gaps: a sensor line the tunnel join calls ambiguous or unmatched carries no
flow key (it keeps its own session id); sensors not tailed by
`backend-worker-enrichment` (endlessh, api-honeypot, dnp3, dicompot) and tanner
have none; a connection that crosses midnight UTC has two session keys, which
the session page joins through the shared community_id.

#### 1b.2 CVE and MITRE ATT&CK enrichment (#4076, #4339)

`apiary-threat-enrich` (called last by `geoip-honeypot`, and the default
pipeline of `llm-analysis`) collects candidate ids from:

- `suricata-rule`: ET rule metadata `cve` and `mitre_technique_id`;
- `suricata-signature`: `CVE-YYYY-NNNN` in the signature text;
- `sensor`: `honeypot.cve`, dionaea's `honeypot.data.cve` (a range such as
  `CVE-2017-0143..CVE-2017-0148` is expanded), ip-enrichment's
  `honeypot.canonical_attck_techniques`;
- `pattern`: an exploit-specific request fragment (table in the pipeline
  params; each names one vulnerability) and the Log4Shell flag;
- `llm`: the model's `mitre_attack` list on `llm-analysis`.

Each candidate is looked up in the knowledge indices through the enrich
policies `apiary-cve-v1` (PUBLISHED records of the CVE Program's cvelistV5) and
`apiary-attack-v1` (current, not revoked or deprecated, techniques of MITRE
attack-stix-data). Only ids found there are written: `vulnerability.id`
(+ `vulnerability.enumeration: CVE`), `threat.technique.id/name` (parents),
`threat.technique.subtechnique.id/name`, `threat.tactic.id/name` (from ATT&CK's
own technique-to-tactic mapping, never from the source) and
`threat.framework`. `apiary.enrichment.*` records the knowledge versions used
(`cvelist_version`, `attack_version`), the sources, and every refused id
(`rejected_cve`, `rejected_attck`), so an invented or revoked id is auditable
but never shown. The model's raw list stays untouched in `mitre_attack`.

The knowledge indices are filled by `Xore-Inc/apiary-analysis:feeds/upstream-knowledge-sync.py`
(below, and `docs/OPERATIONS.md`). `/api/v1/exploits` serves the Exploits
view: every CVE with reach, KEV flag, CVSS and EPSS, the ATT&CK matrices, and
the loaded versions. An ATT&CK technique is an indicator kind (`technique`), so a
matrix cell opens `/ioc/technique/<id>` with its events and sessions.

#4339: `/api/v1/feeds` reads every upstream feed's row in
`apiary-knowledge-meta-v1` (knowledge, IOC exports, YARA and Sigma sources, the
active YARA/Sigma sets, the Sigma run, the VPS Suricata rules) and answers
version, last successful sync, age, status and a state (`fresh`, `failed`,
`stale` past the source's own window, `disabled`); the same rows are in
`/api/v1/source-health` (`feeds`) and, compact, in `/readyz` (`feeds`, detail
only, never part of the readiness verdict). `/api/v1/detections` serves the
Sigma hits the scheduled run stores in `apiary-detections-v1` (one document per
rule and event, rule metadata incl. ATT&CK ids and licence), newest first with a
per-rule rollup, filterable by `session_id`, `event_id`, `rule_id` and `level`
and paged with `size` and `page` (within the newest 10,000; `paging` carries the
page, the count and the range as text). `/api/v1/entities/{key}/timeline` pages
its newest 500 entries the same way when `size` is given, with `kind` to filter
and `cursor` to step (dash#450).
The ATT&CK ids live on the detection document, not on the event the rule
matched, so `/api/v1/ioc/technique/{id}` (and the entity reads under
`ioc:technique:{id}`) also match the events those detections point at
(`event.id`, newest 5000), not only events that carry `threat.technique.id`
themselves (dash#630).

### 1c. Read path: how the dashboard consumes events

| Path | Used by | Contract |
|---|---|---|
| ES query (PIT + `search_after`) | every historical view | 30s timeout, ≤10k window, `_shard_doc` tie-breaker |
| Shared serviceJSON cache | all frontend server functions | 15s TTL in-process + Redis shared layer; ConcurrencyLimiter backpressure |
| SSE `/api/v1/live` | live tail pages | resume carries the full sort tuple, so same-millisecond rows are neither dropped nor duplicated (#1979 closed by #2039) |
| Bounded local-file tail | suricata + portbridge only | the two index families without a `honeypot-v2-*` mirror (#1103 Cat. 2); every other sensor is ES-only by design |

**One non-attacker source is specified but absent.** An authorized Cisco Secure
FMC management-audit export is not a sensor and has no path through any of the
above: it would arrive as operator activity about a real appliance, not as an
attacker touching a decoy, and it must never share a correlation key with the
decoy stream, because the join itself would then manufacture the claim that an
attacker's request caused an operator's change. The normalized shape such an
export would be reduced to, and the invariants that hold regardless of its
actual format, are specified in
[FMC-MANAGEMENT-AUDIT-CONTRACT.md](FMC-MANAGEMENT-AUDIT-CONTRACT.md) (#3215).
Nothing implements it: no normalizer, no connector, no reader, no index family,
and no sensor. The closest existing precedent for the shape it *would* take — a
non-decoy source with its own index, its own mapping, an explicit field
allowlist, and the source's own stable id as the document id — is
`auth-events-worker`, which reads Keycloak's admin API rather than an appliance's
audit view.

---

## 2. Derived intelligence: the worker loops

All loops share one contract: **stateless recomputation over a rolling
window, durable output via idempotent writes** (CAS `seq_no/primary_term`
or deterministic document IDs). If ES is unavailable the loop skips a
cycle; there is no local state to corrupt.

```mermaid
flowchart TB
  raw[("honeypot-v2-* · suricata-v2-*<br/>analysis-result indices")]

  subgraph loops["Loop containers (cadence per env var)"]
    ident["attacker-identity<br/>every 15m · 10d window"]
    corr["correlator<br/>every cycle · full recompute"]
    intr["agent-intrusion<br/>every 300s · 10d window"]
    zpa["zeek-proxy-attribution<br/>every 120s · time-bounded join"]
    alert["alert-notifier<br/>webhook fan-out, cooldown-gated"]
    roll["dashboard-rollups<br/>every ROLLUP_RUN_INTERVAL_SECS (default 300s)"]
    tint["threat-intel<br/>every 15m · 24h lookback"]
  end

  subgraph out["Durable entities"]
    atk[("attackers-v1")]
    cmp[("campaigns-v1")]
    clu[("attacker-clusters-v1")]
    aic[("agent-intrusion-campaigns")]
    st[("dashboard-alert-state-v1")]
    rll[("overview-rollup-v1<br/>geo-rollup-v1<br/>attack-rollup-v1<br/>page-rollup-v1<br/>dashboard-sources-v1")]
  end

  raw --> ident --> atk
  raw --> corr --> cmp & clu
  raw --> intr --> aic
  raw --> zpa
  atk & cmp & aic --> alert --> st
  raw --> roll --> rll
  raw --> tint
  tint -.->|"rewrites source.as.type in place"| raw
```

| Loop | Reads | Writes | Cadence | Notes |
|---|---|---|---|---|
| attacker-identity | `honeypot-v2-*`, `*-analysis-v1` verdicts | `attackers-v1` | 15m | union of observed behavior + analysis verdicts per source IP; standalone Go worker stack |
| correlator | raw events | `campaigns-v1`, `attacker-clusters-v1` | every cycle | pure aggregations, recomputed from scratch; groups ≥2 IPs sharing fingerprint/hash/ASN/provider-class; campaigns (/24, /64) are aggregated in batches of at most 583 groups so no search can pass `search.max_buckets` (#3810) |
| agent-intrusion | raw events | `agent-intrusion-campaigns` | 300s | deterministic criticality rules escalate; LLM never gates escalation; deterministic sha256 campaign_id ⇒ upsert not duplicate |
| zeek-proxy-attribution | zeek flows + portbridge log | flow docs | 120s | attributes relayed flows to attackers; ordering rule above applies here too |
| threat-intel | raw event indices | `source.as.type` in place | 15m run, 5m CIDR reload, 24h lookback | classifies source IPs against `threat-cidrs.csv`; intel labels win over the ingest pipeline's provider class, reproducing the retired Go dashboard's `firstNonEmpty(e.Intel, e.Provider)` precedence at the data layer |
| dashboard-rollups (#2046) | raw event indices (default pattern) | `overview-rollup-v1`, `geo-rollup-v1`, `attack-rollup-v1`, `page-rollup-v1`, `dashboard-sources-v1` | `ROLLUP_RUN_INTERVAL_SECS`, default 300s | `dashboard-sources-v1` (#5013) holds one document per source address of the last ten days; a cycle counts only the addresses anew whose events, first or last time differ, and makes all of it visible at once. Otherwise pure-ES derived overviews the dashboard's overview/map/kill-chain reads slice cheaply instead of re-aggregating raw events per request; `page-rollup-v1` (#3756, #3910) holds the whole aggregation answer of the slow parameter-free reads (`charts/ja4l-fingerprints`, `charts/tcp-stack-clusters`, `charts/ics-functions` one document per protocol, `charts/kill-chain-sankey`, `overview/dashboard` main (heatmap and map points included) and behavior searches, the live window and the single fallback search of `overview/kpis`, `source-health`'s all-time sensor aggregation, `filter-values`, the unfiltered `facets/events`, and `ioc/catalog` for the IOC hub's request: every kind, `range=30d`, `size=100`), served while younger than 15 min and only for the exact request the reader would send (a `request` fingerprint), live query otherwise; `source-health` and the overview sensor list still read the last hour live, so ingest freshness and sensor state never trail by a cycle; a filtered or otherwise parameterised request (facets with a filter, `/api/v1/sources?ips=` (#3909), any other catalog query) never reads it. Each page's refresh cost is logged (`page rollup written`, `took_ms`) and stored in its document. The `sources` page is the exception on two points (#4951): it is stored as ranked rows, at most the busiest 100,000 with the count of all of them, and `/api/v1/sources/page` and `ips.csv` serve the last one up to 24 h old with its age (`snapshot_age_seconds`); without one they read the busiest 1000 live and answer `truncated: true`. No request walks the whole population. `sensor-freshness-watch` fails when any page's snapshot is older than 30 min (#5000); each cycle removes the documents of pages the worker no longer has, so a renamed or retired page does not stay behind (#5132) |
| ml-worker / llm-worker | payloads + events | `ml-anomalies` + `dashboard-ml-anomaly-ack-v1` | continuous | scoring semantics tracked in #1969/#1974 |
| payload-inventory | disk stores | `dashboard-payload-inventory-v1`, `dashboard-payload-bytes-v1` | periodic scan | HEAD-exists fast path (#1221) |
| es-results-importer | root-owned result spools | `*-analysis-v1` | continuous | read-only mirror, shard-partitionable |
| vault-worker (#2290) | `*-analysis-v1`, `llm-analysis` | markdown notes under the knowledge-vault directory (#2289) | `VAULT_POLL_INTERVAL_SECONDS`, default 900s | one note per payload/session entity, sha256-keyed filename ⇒ upsert not duplicate; checkpointed via `knowledge-vault-state-v1`, batch-run so a capture flood can't swamp the vault |

### Snapshot cadence (#4685)

The worker refreshes all pages serially before recent hours, geo and historical
backfill. Each actual start anchors the next interval. The pause is at least
10% of the interval, clamped to 1–30 seconds. A slow cycle never queues
catch-up runs. A 650-second cycle at the 300-second default therefore leaves
680 seconds between starts. A sufficiently slow or failed refresh can still
expire. Readers retain the 900-second limit measured from query start.

Historical work admits at most 24 missing hours, newest first. The coverage
scan and bucket starts share a quarter of the interval, capped at 60 seconds
and cut off 750 seconds into the cycle. An admitted hour finishes both writes.
The limit leaves room for pruning and the pause while allowing some historical
progress under load. Watch the worker's `history_budget_ms`, `backfilled`
(successful pairs) and `total_ms`. Sustained zero progress warrants checking
recent, page and geo search costs.

Page refresh logs include `page`, `queue_ms` from the start of the serial
pass, search `elapsed_ms`, Elasticsearch `took_ms` when available and
`partial` for returned results. Partial answers never replace a good document.
On the reader, inspect these metrics by registered page ID.

- `apiary_backend_page_last_read_age_ms` records age at lookup and disappears
  when the last read had no parseable timestamp.
- `apiary_backend_page_expired_reads_total` counts reads beyond 900 seconds.
- `apiary_backend_page_live_fallbacks_total` counts eligible snapshot misses
  handed back to the caller. Parameterized requests bypassing the cache are
  excluded. A handler can combine misses into one live search.

Run `cargo test --locked cadence_tests -- --nocapture` in the backend for
the deterministic comparison. Across 1,900 simulated reads with slow geo,
missing history and a single failed refresh, p95 document age fell from 950
to 490 seconds and expired reads requiring fallback from 190 to 10. Historical
progress fell from 144 to 66 hours over the same 95 minutes.

### Map snapshot (#4688)

The dashboard rollup worker replaces `geo-rollup-v1/_doc/current` with
one conditional write. A realtime GET returns a complete 24-hour window
with up to 500 pins. Readers ignore legacy city documents. A complete
empty window clears the map. A failed search or write leaves the last
successful snapshot available for 15 minutes from the window end.

The overview and sources responses expose `map_snapshot_age_seconds`.
A null age means the dedicated snapshot was unused. When a map is
requested without a usable snapshot, the overview tries its 48-hour
page cache and then a live aggregation. Monitor
`apiary_backend_geo_rejected_publications_total` on the worker and
`apiary_backend_geo_live_fallbacks_total` on the serving tier.

The snapshot also counts what its pins leave out (#4684): events with a
source address, with a country and with a city, and the number of places.
`GET /api/v1/sources/geography` returns the pins and the ten-day country
totals, each with its window, coverage and state. Without a usable snapshot
it runs a live 48-hour search, then falls back to the last snapshot, up to a
day old, marked `stale`. `GET /api/v1/sources/page?view=rows` reads no map,
so filters and pages of the list cost only their rows. The deployment's own
addresses are never located and never counted in a place or source chart; which
ones they are is in [GeoIP and threat intel](GEOIP-THREAT-INTEL.md).

Operational caveat from #1980 — worker panics used to kill the whole
container on one malformed document — is fixed: every runloop carries a
`recover()` boundary now, so a poison document fails that iteration, not
the loop's uptime.

### Slow custom reads stay synchronous (#4662)

#4662 asked whether an aggregate over a range the operator chose should run as
an Elasticsearch async search with a resumable, cancellable handle. Measured on
2026-12-27 on the live store (9.6.0): no, it should not.

- The slowest snapshot reads (sources, TCP-stack clusters, JA4L fingerprints,
  ICS functions; `page_rollup.rs`) take no time range. Of the reads that do, the
  IOC catalogue stops at 30 days and the kill-chain sankey at 168 hours. The
  explorer facets over all history are the widest: about 84 million documents
  in 447 shards, and the one measured here. The IOC catalogue with a text query
  was not measured.
- Unprofiled, one facets request over all history took 3.6 to 5.7 seconds,
  with or without a text query; a 25-day window took 6.9 in one run. The backend and the dashboard both give up after 30 seconds, a
  viewer's text search after 10.
- 25 days with `profile`, run async, sync, sync, async: 10.6, 13.2, 8.5 and 8.5
  seconds (profiling adds cost), with the same answer each time, the shard work
  moving with the duration in both modes and no parent breaker trip or search or
  write rejection. Async search changes who waits, not how much work there is.
- A submitted search answers `is_partial` after the one-second wait and ends with
  an `id` that must be deleted or left to expire (about 28 KB per facets result
  here).

So there is no job module, handle or status view. Reopen this when a custom read
that an operator needs comes near the 30-second limit: then measure that request
with a fixed end time (a window that ends "now" gives two runs two answers) and
treat `is_running`, `is_partial`, `timed_out` and failed shards as incomplete.
A viewer's concurrent text searches were not load-tested.

---

## 3. Payload lifecycle

Captures are content, never configuration; nothing captured is ever
executed inside the fleet.

```mermaid
flowchart LR
  up1["cowrie downloads/uploads"] --> store[("logs/cowrie/downloads")]
  up2["dionaea captures"] --> store2[("dionaea-lib volume")]
  up3["inline scripts"] --> store3[("script-payloads, SHA-256-named inert")]

  store & store2 & store3 --> dedupe["payload-dedupe<br/>SHA-256 + same-FS hard links"]
  store & store2 & store3 --> yara["YARA scanner<br/>networkless · read-only"]
  yara --> yout[("yara-results/results.json")]

  store & store2 & store3 & yout --> inv["inventory worker"] --> ix[("dashboard-payload-inventory-v1<br/>dashboard-payload-bytes-v1")]

  ix --> wb{"Analyst dispatch:<br/>payload workbench"}
  wb -->|"hash-only .request markers"| spools["analysis spools:<br/>ghidra · linux sandbox · windows sandbox<br/>GHOSTS · revdeck · CAPE"]
  spools --> results["result dirs (root-owned)"] --> importer["es-results-importer"] --> aix[("*-analysis-v1")]
  aix --> dash2["dashboard: /payloads, workbench,<br/>investigate surfaces"]
```

Key invariants:

- **Hash-only handoff.** Workbench requests are empty `<sha256>.request`
  marker files. No sample bytes, paths, or commands cross a privilege
  boundary; the receiving root-owned service resolves the hash inside its
  own approved roots and recomputes SHA-256 before use.
- **Dedupe preserves every path**, hard-linking duplicates on the same
  filesystem only — source labels survive because the inventory merge keys
  on hash but keeps every contributing store.
- **Static analysis cache is content-addressed**
  (`dashboard-static-analysis-v1`): immutable per hash, so hits never need
  invalidation.
- **Verdict discipline.** Static ≠ dynamic ≠ IDS ≠ correlation evidence;
  timeouts/failures stay visibly distinct from "clean". Scores are triage
  aids wired to nothing automatic — no firewall changes, reporting, or
  execution ever fires off a score alone.

### What became of a file Zeek saw (#4670)

The proxy Zeek carves files (`swarm/stacks/elk/configs/extract.zeek`) and its
`files.log` rows (`zeek-proxy-v1-files-*`) are the record of each sighting:
`disposition` (`skipped_own_service`, `extraction_requested`,
`extraction_refused`, `no_file_id`) is set at the branch that decided it,
`sha256` is the content of a file it asked to extract, and Zeek's own
`extracted_cutoff`, `missing_bytes` and `timedout` say what is not whole. Zeek
writes no hash for a stream with a gap, and the hash of a cut-off file is of the
whole stream, not of the stored part. The importer marks such records `partial`.

The backend counts the last 24 hours by outcome on each source-health read and
stores nothing per sighting (`backend-service/src/file_disposition.rs`). Whole
files are matched by content, so a second sighting of the same bytes is
accounted for and two file IDs are never confused. Only a whole file that is in
neither the inventory nor `extracted-files-v1-*` after 30 minutes is
unexplained. A row without `disposition` is "not recorded", never guessed. The
edge Zeek extracts nothing, so its rows are not counted.
### Capture loss (#4654)

A quiet sensor and a sensor that misses traffic look the same in the event
indices. Two measurements tell them apart, kept separate:

| Collector | Record | How often | Loss share |
|---|---|---|---|
| Suricata (edge) | eve `stats`: `capture.kernel_packets` / `kernel_drops`, cumulative | 60 s | drop difference / packet difference (the kernel's packet count includes the dropped ones) |
| Zeek (edge), Zeek (relay side) | `capture_loss.log`: `gaps` / `acks` per interval | 15 min | gaps / acknowledgements, TCP only |

Filebeat sends both to `capture-stats-v1-*`, never to the event indices: a
record a minute there would read as a sensor that still hears something.
`/api/v1/source-health` turns the last 24 hours into hour windows. A window is
`loss` at 1 % or more; a healthy `ok` needs three quarters of the hour measured,
no counter restart and enough traffic. Otherwise it reads `incomplete`,
`insufficient_traffic`, `counters_unavailable` or `no_data`; a collector whose
records stopped is `stale`, one that never sent any is `not_collected`.
Suricata's local `stats.log` keeps the full counters.

---

### Requests to our own services

The dashboard, the sign-in, the tools behind the proxy and our public sites share
the proxy and the tunnel with the decoys. Requests to the platform's own services
are kept without content: they say when, from which address, with which method and
what was answered, and go into `own-service-v1-*`. Nothing that lists, counts or
charts visitors reads that family, and the API's account has no right to it;
administrators find it in Kibana ("Requests to our own services").

| Where | What decides | What stays |
|---|---|---|
| Proxy log (`filebeat.yml`, input `traefik-access`) | the router: list `OWN` | `service` (dashboard, sign-in, tools): no path, name, referrer or client text. `site` (a public page): also the path, without its query, because an attack path says something about its sender |
| Sensor behind the proxy (`zeek-proxy/own-services.zeek`) | the published port: list `ports` | one row in `own_service.log` instead of `http.log`; a WebSocket row says only that one was opened; no file is cut out of the traffic |

The name a request was sent to never decides. A decoy answers under our names too,
and a request it answered is a decoy's and stays complete. A request no router took
is a visitor's on a public entry point, where every host name has a router and only a
request without one is left over; on `traefik-local` and `traefik-oidc` it is ours. A
line that cannot be read goes to the administrators' family whole
(`own_service: unread`).

The public sensors see these requests only as encrypted connections; their alerts
and connection records stay as they are. `network.community_id` leads from a request
in `own-service-v1-proxy-*` to them.

Failed sign-ins do not come from here. They come from Keycloak's own event store:
the `auth-events-worker` of apiary-analysis reads its admin API and writes
`auth-failure-events` (who, when, from where).

A new router or published port has to be put in one of the two lists or named as a
decoy's; `scripts/tests/test_own_service_records.py` fails until it is.

## 4. Index catalog

Producer → consumer summary (verified during the #1960 review; each derived
index has exactly one writer):

| Index family | Written by | Read by |
|---|---|---|
| `honeypot-v2-*`, `suricata-v2-*`, `portbridge-v2-*` | Filebeat (+ ingest pipeline) | dashboard, all workers, Kibana, EveBox (`suricata-*`) |
| `capture-stats-v1-*` | Filebeat (no ingest pipeline) | source-health capture-loss windows |
| `dead-letter-honeypot` | ES (rejected docs) | dead-letters page, source-health |
| `attackers-v1` | attacker-identity-worker | backend-service (attackers, overview, graphs) |
| `campaigns-v1`, `attacker-clusters-v1` | correlator-worker | backend-service (clusters, kill-chain, investigate) |
| `agent-intrusion-campaigns` | backend-service agent_intrusion loop | agent-campaigns page |
| `ghidra-analysis-v1`, `sandbox-analysis-v1`, `github-analysis-v1`, `workbench-runs-v1`, `cape-analysis-v1`, `revdeck-analysis-v1` | es-results-importer | identity worker, investigate/payload surfaces |
| `yara-analysis-v1` | YARA join via inventory | backend-service charts + investigate |
| `dashboard-payload-inventory-v1`, `dashboard-payload-bytes-v1` | payload-inventory-worker | payloads page, charts |
| `dashboard-canarytokens-v1` | canarytokens-adapter | canarytokens page + settings pane |
| `cowrie-ttylog-v1` | Filebeat | tty-replay, recordings |
| `mailoney-mail-v1` | Filebeat | sessions/mail views |
| `reporter-metrics-v1` | reporter | settings stats pane |
| `dashboard-alert-state-v1` | alert-notifier loop | alerts page |
| `dashboard-alert-windows-v1` | backend API (admins) | alert-notifier: what to hold, alerts page |
| `overview-rollup-v1`, `geo-rollup-v1`, `attack-rollup-v1` | dashboard-rollups loop (#2046) | overview/map/kill-chain dashboard reads |
| `dashboard-sources-v1` | dashboard-rollups loop (#5013) | `/api/v1/sources`, `/api/v1/sources/page` and the `ips.csv` export; the backend creates the index with its mapping |
| `page-rollup-v1` | dashboard-rollups loop (#3756, #3910) | `charts/ja4l-fingerprints`, `charts/tcp-stack-clusters`, `charts/ics-functions`, `charts/kill-chain-sankey`, `overview/dashboard`, `overview/kpis`, `source-health`, `filter-values`, unfiltered `facets/events`, the IOC hub's `ioc/catalog` |
| `ml-anomalies`, `dashboard-ml-anomaly-ack-v1` | ml/llm workers | ml-anomalies page, composite score |
| `dashboard-users-v1`, `dashboard-workbench-runs-v1`, `dashboard-workbench-comparisons-v1`, `dashboard-run-subscriptions-v1`, `dashboard-run-updates-v1`, report/problem-report indices | backend-service itself | their pages |

Retention specifics (ILM, pcap ceilings, snapshots) live in
[STORAGE.md](STORAGE.md#retention-and-lifecycle).
