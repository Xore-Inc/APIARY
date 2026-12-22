# Sensor inventory: where every sensor is wired today (#4112)

Snapshot of `main` at ce26f80d (2026-12-22), after the adoption of every sensor except the
two Elasticsearch decoys. The two tables are the output of
`scripts/apiary addon inventory --dashboard <apiary-dashboard>/src/lib/sensorSpecs.ts`,
which reads the files listed below; re-run it to refresh them. The add-on manifests
(`addons/*/addon.yaml`, [EXAMPLE.md](EXAMPLE.md)) own the rows marked generated for every
`enabled` sensor.

## The places a sensor touches

A sensor is not one file. It is spread over these places; the last column says what the
add-on tool does with each:

| # | place | file | what it holds | add-on |
|---|---|---|---|---|
| 1 | Swarm stack | `swarm/stacks/sensor-<x>/stack.yml` | service, image pin, host-mode ports, log bind, overlay subnet, hardening, healthcheck, pause label; one Arcane `swarm_stack` sync each | generated (whole file) |
| 2 | Compose rollback | `arcane/home/honeypot-<x>/compose.yml` | the pre-Swarm definition kept as rollback (#3956 decides its removal) | out of scope |
| 3 | portbridge rule | `vps/docker-compose.yml`, one shared `RULES=` string, and its live copy in `swarm/stacks/vps-portbridge/stack.yml` | `proto:public:10.8.0.2:host[:pp]`, `:pp` = PROXY header | token added/removed by `enable`/`disable` |
| 4 | VPS firewall | `vps/honeypot-firewall.sh` `TCP_PORTS` / `UDP_PORTS` | the public port | port added/removed by `enable`/`disable` |
| 5 | homeserver guard | `ops/firewall/hosts/homeserver-swarm-host-ports.txt` | host port, dropped unless from the VPS hub on wg0 | GENERATED region |
| 6 | Filebeat input | `arcane/home/honeypot-elk/analysis/filebeat.yml`, input `honeypot-json`, and its live copy `swarm/stacks/elk/configs/filebeat.yml` (config `elk_filebeat_config_vN`) | a raw `/logs/<x>/*.json` path, or nothing when the sensor is read from `/logs/enriched/*.json` | GENERATED region |
| 7 | enrichment roster | `arcane/home/honeypot-dashboard/backend-service/src/ip_enrichment/mod.rs` `discover_sources` | tunnel-join sensors: raw log → `enriched/<x>.json` with the attacker address | checked (code) |
| 8 | persona fields | `filebeat.yml` processors, `add_fields` on `log.file.path` | persona/site/asset/organization under `honeypot.*` | GENERATED region |
| 9 | index, pipeline, ILM | `arcane/home/honeypot-init/analysis/elasticsearch-setup.sh` | the shared `honeypot-v2-*` template, `geoip-honeypot` default pipeline, `honeypot-30d` ILM; per-sensor branches inside the pipeline for a few sensors | shared route; custom template + pipeline generated (installed from phase 2) |
| 10 | topology | `backend-service/src/topology.rs` `EXPOSURE` | public/host ports and PROXY flag per sensor, for the backend's portbridge join | checked (code) |
| 11 | backend match arms | `event_detail.rs`, `sensors.rs`, `ip_enrichment/*` and others | per-sensor field decoding and classification | out of scope (code) |
| 12 | dashboard catalog | apiary-dashboard `src/lib/sensorSpecs.ts` | sensor page: kind, columns, artefacts, tops, measures | `addons/catalog.json` (payload of the planned catalog endpoint) |
| 13 | pause roster | `scripts/honeypot-pause.sh` `CLASSIFICATION` (Compose) and the `apiary.pause` stack labels (Swarm) | pause verdict | label generated in the stack |
| 14 | log pruning | `arcane/home/honeypot-utilities/analysis/log-maintenance.sh` | retention of the sensor's log directory | out of scope |

## Ports, Filebeat and personas

Columns: the stack that runs the sensor; the
`EXPOSURE` ports with the matching `RULES` token (`:pp` = PROXY protocol); whether the
public port is in the VPS firewall list and the host port in the homeserver guard list
(✓, or the missing ports); how Filebeat reads it; whether a persona processor exists;
the sensor's add-on status.

| sensor | stack | public → host (RULES) | firewall | guard | Filebeat reads | persona | add-on |
|---|---|---|---|---|---|---|---|
| api-honeypot | sensor-api-honeypot | tcp/8888→18083:pp | ✓ | ✓ | raw `/logs/api-honeypot/*.json` |  | enabled |
| beelzebub | sensor-beelzebub | tcp/389→19389<br>tcp/2200→19220<br>tcp/8000→19800<br>tcp/8880→19880 | ✓ | ✓ | enriched ← `beelzebub/beelzebub.json` (enrich_beelzebub_line) | ✓ | enabled |
| canarytokens | canarytokens | – | ✓ | ✓ | raw `/logs/canarytokens/*.json` |  | enabled |
| cisco-asa-honeypot | sensor-cisco-asa | tcp/8443→8443:pp<br>udp/500→500 | ✓ | ✓ | enriched ← `cisco-asa-honeypot/cisco-asa-honeypot.json` (enrich_line) |  | enabled |
| citrix-honeypot | sensor-citrix | tcp/4443→443:pp | ✓ | ✓ | enriched ← `citrix-honeypot/citrix-honeypot.json` (enrich_line) |  | enabled |
| conpot | sensor-conpot | tcp/102→102:pp<br>tcp/502→502:pp<br>tcp/44818→44818:pp<br>udp/161→19161<br>udp/623→623<br>udp/47808→47808 | ✓ | ✓ | see notes | ✓ | enabled |
| conpot-guardian | sensor-conpot-guardian | tcp/10001→10001:pp | ✓ | ✓ | see notes | ✓ | enabled |
| conpot-iec104 | sensor-conpot-iec104 | tcp/2404→2404:pp | ✓ | ✓ | see notes | ✓ | enabled |
| conpot-kamstrup | sensor-conpot-kamstrup | tcp/1025→1025:pp<br>tcp/50100→50100:pp | ✓ | ✓ | see notes | ✓ | enabled |
| conpot-s7-1200 | sensor-conpot-s7-1200 | tcp/1102→1102:pp<br>tcp/1502→1502:pp | ✓ | ✓ | see notes | ✓ | enabled |
| conpot-s7-1500 | sensor-conpot-s7-1500 | tcp/2102→2102:pp<br>tcp/2502→2502:pp | ✓ | ✓ | see notes | ✓ | enabled |
| cowrie | sensor-cowrie | tcp/22→19022<br>tcp/23→19023 | ✓ | ✓ | enriched ← `cowrie/cowrie.json` (enrich_line) | ✓ | enabled |
| dicompot | sensor-dicompot | tcp/11112→11112:pp | ✓ | ✓ | raw `/logs/dicompot/*.json` |  | enabled |
| dionaea | sensor-dionaea | tcp/21→21<br>tcp/135→135<br>tcp/445→445<br>tcp/1433→1433<br>tcp/1723→1723<br>tcp/1883→1883<br>tcp/3306→3306<br>tcp/5060→5060<br>tcp/9100→9100<br>tcp/11211→11211<br>tcp/27017→27017<br>udp/69→1069<br>udp/1900→1900<br>udp/5060→5060 | ✓ | ✓ | enriched ← `dionaea/dionaea.json` (enrich_line) | ✓ | enabled |
| dnp3 | sensor-dnp3 | tcp/20000→20000:pp | ✓ | ✓ | raw `/logs/dnp3/*.json` |  | enabled |
| dns-honeypot | sensor-dns-honeypot | udp/53→19053 | ✓ | ✓ | enriched ← `dns-honeypot/dns-honeypot.json` (enrich_line) |  | enabled |
| elasticpot | sensor-elasticpot | tcp/9201→9201 | ✓ | ✓ | enriched ← `elasticpot/elasticpot.json` (enrich_line) | ✓ | pilot |
| endlessh | sensor-endlessh | tcp/2022→19024:pp | ✓ | ✓ | raw `/logs/endlessh/*.json` |  | enabled |
| galah | sensor-galah | tcp/8889→8888 | ✓ | ✓ | enriched ← `galah/event_log.json` (enrich_galah_line) | ✓ | enabled |
| hellpot | sensor-hellpot | tcp/8080→8080 | ✓ | ✓ | enriched ← `hellpot/HellPot.log` (enrich_hellpot_line) | ✓ | enabled |
| http-honeypot | sensor-http | tcp/8081→19081:pp | ✓ | ✓ | enriched ← `http-honeypot/http.json` (enrich_line) |  | enabled |
| mailoney | sensor-mailoney | tcp/25→25 | ✓ | ✓ | enriched ← `mailoney/mailoney.json` (enrich_line) |  | enabled |
| multipot | sensor-multipot | tcp/110→19110:pp<br>tcp/143→19143:pp<br>tcp/1080→19180:pp<br>tcp/2375→19375:pp<br>tcp/2575→19257:pp<br>tcp/5432→19432:pp<br>tcp/5555→19555:pp<br>tcp/5900→19590:pp<br>tcp/6379→19379:pp<br>tcp/9200→19200:pp | ✓ | ✓ | enriched ← `multipot/multipot.json` (enrich_line) |  | pilot |
| rdp-honeypot | sensor-rdp | tcp/3389→3389:pp | ✓ | ✓ | enriched ← `rdp-honeypot/rdp-honeypot.json` (enrich_line) |  | enabled |
| sentrypeer | sensor-sentrypeer | tcp/5070→5070<br>udp/5070→5070 | ✓ | ✓ | enriched ← `sentrypeer/sentrypeer.json` (enrich_sentrypeer_line) | ✓ | enabled |
| snare | sensor-snare | – | ✓ | ✓ | see notes |  | enabled |
| sonicwall-sma-honeypot | sensor-sonicwall-sma | tcp/8543→8543:pp | ✓ | ✓ | enriched ← `sonicwall-sma-honeypot/sonicwall-sma-honeypot.json` (enrich_line) |  | enabled |

## Code and scripts that name each sensor

Columns: backend source files (tests excluded, `topology.rs` counted above) that name the
sensor id; whether `elasticsearch-setup.sh` names it (a sensor-specific pipeline branch);
whether the Compose pause roster names it; whether the log pruner covers its directory;
whether the dashboard's `sensorSpecs.ts` has an entry.

| sensor | backend files naming it | ingest pipeline | pause roster | log pruner | sensorSpecs.ts |
|---|---|---|---|---|---|
| api-honeypot | `event_detail.rs`, `sensors.rs` | – | – | ✓ | ✓ |
| beelzebub | `criticality_rules.rs`, `event_detail.rs`, `ip_enrichment/canonical.rs`, `ip_enrichment/mod.rs`, `ip_enrichment/sensors.rs` | ✓ | ✓ | ✓ | ✓ |
| canarytokens | `canarytokens.rs`, `contract.rs`, `entity_details.rs`, `event_detail.rs`, `openapi.rs`, `sensors.rs`, `stores.rs` | – | ✓ | ✓ | ✓ |
| cisco-asa-honeypot | `entity_details.rs`, `event_detail.rs`, `events.rs`, `ip_enrichment/canonical.rs`, `ip_enrichment/mod.rs`, `ip_enrichment/sensors.rs`, `secrets_boundary.rs`, `sensors.rs` | – | ✓ | ✓ | ✓ |
| citrix-honeypot | `event_detail.rs`, `ip_enrichment/attck.rs`, `ip_enrichment/canonical.rs`, `ip_enrichment/mod.rs`, `sensors.rs` | – | ✓ | ✓ | ✓ |
| conpot | `attackers_page.rs`, `event_detail.rs`, `ip_enrichment/attck.rs`, `ip_enrichment/canonical.rs`, `ip_enrichment/mod.rs`, `ip_enrichment/sensors.rs`, `ip_enrichment/tftp.rs`, `page_compose.rs`, `sensors.rs`, `shell_summary.rs` | ✓ | ✓ | ✓ | ✓ |
| conpot-guardian | `event_detail.rs` | – | ✓ | ✓ | ✓ |
| conpot-iec104 | – | – | ✓ | ✓ | ✓ |
| conpot-kamstrup | `ip_enrichment/mod.rs` | – | ✓ | ✓ | ✓ |
| conpot-s7-1200 | `ip_enrichment/attck.rs`, `ip_enrichment/mod.rs`, `ip_enrichment/sensors.rs` | – | ✓ | ✓ | ✓ |
| conpot-s7-1500 | `ip_enrichment/sensors.rs` | – | ✓ | ✓ | ✓ |
| cowrie | `aggregates.rs`, `attacker_identity.rs`, `attackers_page.rs`, `credential_view.rs`, `criticality_rules.rs`, `dashboard.rs`, `detail.rs`, `entity_details.rs`, `event_detail.rs`, `events.rs`, `exports.rs`, `facets.rs`, `health.rs`, `ip_enrichment/attck.rs`, `ip_enrichment/canonical.rs`, `ip_enrichment/mod.rs`, `ip_enrichment/pending.rs`, `ip_enrichment/sensors.rs`, `ip_enrichment/viamap.rs`, `live.rs`, `loop_health.rs`, `overview_page.rs`, `page_compose.rs`, `page_rollup.rs`, `payload_inventory.rs`, `payload_seen.rs`, `payload_static.rs`, `payloads_page.rs`, `report_pdf.rs`, `secrets_boundary.rs`, `sensors.rs`, `session.rs`, `shell_summary.rs`, `source_group.rs`, `sources_list.rs` | ✓ | ✓ | ✓ | ✓ |
| dicompot | `event_detail.rs`, `sensors.rs` | – | ✓ | ✓ | ✓ |
| dionaea | `dashboard.rs`, `detail.rs`, `event_detail.rs`, `events.rs`, `ip_enrichment/canonical.rs`, `ip_enrichment/mod.rs`, `ip_enrichment/sensors.rs`, `ip_enrichment/tftp.rs`, `loop_health.rs`, `overview_page.rs`, `payload_inventory.rs`, `payload_seen.rs`, `payloads_page.rs`, `sensors.rs`, `shell_summary.rs`, `source_group.rs`, `sources_list.rs`, `worker.rs` | ✓ | ✓ | ✓ | ✓ |
| dnp3 | `charts.rs`, `event_detail.rs`, `events.rs`, `ip_enrichment/attck.rs`, `sensors.rs` | – | ✓ | ✓ | ✓ |
| dns-honeypot | `entity_details.rs`, `event_detail.rs`, `ip_enrichment/canonical.rs`, `ip_enrichment/mod.rs`, `ip_enrichment/sensors.rs`, `sensors.rs` | – | – | ✓ | ✓ |
| elasticpot | `criticality_rules.rs`, `event_detail.rs`, `ip_enrichment/mod.rs`, `ip_enrichment/sensors.rs`, `sensors.rs` | – | ✓ | ✓ | ✓ |
| endlessh | `charts.rs`, `event_detail.rs`, `sensors.rs` | ✓ | ✓ | ✓ | ✓ |
| galah | `event_detail.rs`, `ip_enrichment/mod.rs`, `ip_enrichment/sensors.rs`, `sensors.rs` | – | ✓ | ✓ | ✓ |
| hellpot | `attackers_page.rs`, `event_detail.rs`, `ip_enrichment/attck.rs`, `ip_enrichment/mod.rs`, `ip_enrichment/sensors.rs`, `sensors.rs` | – | ✓ | ✓ | ✓ |
| http-honeypot | `entity_details.rs`, `event_detail.rs`, `events.rs`, `exploits.rs`, `exports.rs`, `ip_enrichment/canonical.rs`, `ip_enrichment/mod.rs`, `ip_enrichment/sensors.rs`, `secrets_boundary.rs`, `sensors.rs`, `session.rs` | – | – | ✓ | ✓ |
| mailoney | `event_detail.rs`, `ip_enrichment/canonical.rs`, `ip_enrichment/mod.rs`, `ip_enrichment/sensors.rs`, `sensors.rs` | – | ✓ | ✓ | ✓ |
| multipot | `attacker_identity.rs`, `event_detail.rs`, `events.rs`, `ip_enrichment/canonical.rs`, `ip_enrichment/mod.rs`, `ip_enrichment/sensors.rs`, `sensors.rs` | – | ✓ | ✓ | ✓ |
| rdp-honeypot | `es.rs`, `event_detail.rs`, `ip_enrichment/attck.rs`, `ip_enrichment/canonical.rs`, `ip_enrichment/mod.rs`, `sensors.rs` | – | ✓ | ✓ | ✓ |
| sentrypeer | `event_detail.rs`, `ip_enrichment/mod.rs`, `ip_enrichment/sensors.rs`, `sensors.rs` | – | ✓ | ✓ | ✓ |
| snare | `sensors.rs` | – | ✓ | – | – |
| sonicwall-sma-honeypot | `ip_enrichment/mod.rs` | – | ✓ | ✓ | – |

Enrichment roster sources without an EXPOSURE row (no own public port):

- `dionaea-incident` ← `dionaea/dionaea_incident.json` (enrich_dionaea_incident_line)
- `tanner` ← `tanner/tanner_report.json` (enrich_line)

## Notes

- **Read paths.** Tunnel-join sensors (no PROXY header) see the VPS hub address, so the
  enrichment worker joins portbridge's connection log and writes `enriched/<x>.json`;
  Filebeat tails only that copy, never the raw path (a raw path tailed as well would ship
  every event twice; `scripts/apiary addon validate` checks it). PROXY sensors that log the
  attacker themselves (api-honeypot, dnp3, dicompot, endlessh) and canarytokens are tailed
  raw. The conpot personas reach the roster through the persona loop in `discover_sources`
  (one `enriched/conpot-<persona>.json` per persona directory found on disk), hence "see
  notes" in the table.
- **No sensor runs under Compose any more.** The Compose files stay as rollback copies
  (#3956). dionaea's TFTP (public udp 69 → host 1069) is served by the `tftp-relay` service
  of the `sensor-dionaea` stack. tanner and canarytokens are stacks of several services and
  keep their names (`tanner`, `canarytokens`).
- **Traefik sensors.** snare and canarytokens are reached through Traefik hostnames, not
  portbridge, so they have no RULES token.
- **Own index.** `dionaea-incident` is the one stream with its own template
  (`dionaea-incidents-v1-*`) and input (`dionaea-incidents-raw-v1`); every other sensor
  shares `honeypot-v2-*`, `geoip-honeypot` and `honeypot-30d`.
- **Timestamps.** Filebeat sets `@timestamp` to the time it reads a line, not the event's
  own time, and the session key is built from that day. The golden tests normalise it.
- **Guard checksum.** The guard script checksums the whole guard file, comments included.
  Any edit to it (an add-on cutover included) needs `rollback` then `apply` on the host,
  even when the row set is unchanged.
- **Pause roster.** `scripts/honeypot-pause.sh` still classifies the Compose stack names;
  dns-honeypot, http/api-honeypot and the conpot personas moved to Swarm and
  carry their verdict as `apiary.pause` labels in their stack files instead.

## Pilots (phase 1)

| sensor | why this one | attribution | read path |
|---|---|---|---|
| endlessh | simple TCP sensor | PROXY protocol (`:pp`) | raw |
| mailoney | credentials and commands (AUTH PLAIN, envelopes, message bodies) | tunnel join | enriched (`enrich_line`) |
| dns-honeypot | UDP | tunnel join | enriched (`enrich_line`) |

They are the first adopted add-ons (`status: enabled`): the manifest owns the stack file,
the image digest, the guard row and the raw Filebeat path. Going live is the coordinated
deploy in [EXAMPLE.md](EXAMPLE.md), "Going live". Every other sensor followed in
batches (the plan is on #4112) and is `enabled` too, except multipot and elasticpot: the
Elasticsearch decoys stay `status: pilot`, with their hand-written files as owner, until
their live adoption is decided.
