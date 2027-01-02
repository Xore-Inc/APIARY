# Operating the stack

[← back to README](../README.md)

Personas, the seeded cowrie filesystem, GeoIP enrichment, and how to actually
read the data once it's flowing.

## Persona inventory

Every sensor belongs to a stable fictional organization/site/asset identity in
[Xore-Inc/apiary-sensors:personas/personas.json](https://github.com/Xore-Inc/apiary-sensors/blob/main/personas/personas.json). Native sensors include these
fields in JSON; Filebeat enriches upstream logs that cannot. The dashboard makes
persona, site, and asset labels clickable so investigations can span protocols
without confusing defender-side identity with the attacker's ASN organization.
See [personas/README.md](personas/README.md) for the complete matrix and validator.

## Seeded filesystem (cowrie)

The fake shell is a believable in-use NexusAI GPU inference node, not an empty
box — realistic `/etc/passwd`, inference services, a credential-laden `.env`,
`.bash_history`, nginx/cron configs and logs (all fictional). Baked at build time; details in
[cowrie/README-fs.md](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/cowrie/images/cowrie/README-fs.md).

## GeoIP

The custom dashboard, Arkime, and Elasticsearch all share the same local
MaxMind GeoLite2 MMDB files under `analysis/geoip/`, kept current by the
`hp-geoipupdate` container (`docker compose -f compose.yml --profile
geoip-update up -d geoipupdate`, needs `MAXMIND_ACCOUNT_ID` /
`MAXMIND_LICENSE_KEY` in the honeypot-init stack's `.env`, managed by
Arcane). Dashboard lookups happen after
portbridge real-IP correlation, support IPv4/IPv6, and add country, city,
coordinates, accuracy radius, ASN, organization, and cloud/hosting/scanner
classification without sending attacker IPs to an external lookup API.

Two independent geo integrations, same source files:

- **Arkime** reads `analysis/geoip/GeoLite2-{Country,ASN}.mmdb`, mounted
  read-only into both capture and viewer at `/opt/arkime/geo` and configured
  via `geoLite2Country`/`geoLite2ASN` in
  [arkime/config.ini](../arcane/home/honeypot-elk/arkime/config.ini). Sessions
  get country + ASN. (#2713: this used to point at a separate,
  never-automated `arkime/geo/` directory populated by hand from db-ip.com —
  retired in favor of the same files everything else already uses.)
- **Elasticsearch** enriches every `suricata-*` and `honeypot-v2-*` event (and
  the portbridge, zeek, extracted-files, huginn and traefik families) through
  the `geoip-honeypot` ingest pipeline (set as `index.default_pipeline` on 8 of
  the init stack's 33 index templates), writing ECS `source.geo` / `source.as` / `destination.geo`
  with city-level lat/lon — this is what powers Kibana maps
  (`source.geo.location` is mapped as `geo_point`), from
  `GeoLite2-City.mmdb` mounted at
  `analysis/geoip/ → /usr/share/elasticsearch/config/ingest-geoip`, with
  `ingest.geoip.downloader.enabled=false` (ES's own auto-downloader needs
  egress the home server doesn't have).

The `.mmdb` files themselves are not in git; `hp-geoipupdate` refreshes them
on `GEOIPUPDATE_FREQUENCY` (hours) automatically once credentials are set —
no manual download/copy step.

> **Elasticsearch field limits:** Suricata's EVE output creates so many
> dynamic fields that the default 1000-field index cap breaks ingest — every
> event is 400-rejected and filebeat silently drops it (this bit us on
> 2026-07-19: Kibana "froze" while eve.json was fine). The `suricata-*`
> template raises the limit to 5000; stats live in their own event-type index.
> Honeypot source objects use a bounded `flattened` mapping.

## Analyse the data

The one-shot `honeypot-kibana-setup` job installs normalized honeypot,
Suricata, and dead-letter data views plus the **XORE Honeypot — enriched
investigation** dashboard. Panels cover recent attacks, OT personas,
commands/credentials, payloads, enriched IDS alerts, and ingest failures.

The job (`arcane/home/honeypot-init/analysis/honeypot-kibana-setup.py`) waits up to 5 minutes for Kibana,
then reads each data view, saved search and dashboard and writes only what is
missing or differs, so a second run writes nothing. It follows every dashboard
panel to its data view afterwards. Any other answer than success ends it with
`FAILED at <step>` and exit 1, which also fails the deploy of `honeypot-init`.
It sets the default data view only when none is set or the set one is gone. A
change to one of the nine `hp-*` searches or two dashboards in Kibana is put
back at the next run; save a copy under another name to keep it.

- **Dashboard** → `https://honeypot.<domain>`, served since 2026-10-30 by
  [Xore-Inc/apiary-dashboard](https://github.com/Xore-Inc/apiary-dashboard)
  (since #3592 group 6 the swarm stack `dashboard`, `swarm/stacks/dashboard`,
  on `10.8.0.2:19092`; the Compose `hp-apiary-dashboard` is the stopped
  rollback). It authenticates with its own native OIDC session
  against Keycloak directly (client `apiary-dashboard-rewrite`; no gateway
  hop, unlike the investigation UIs below, #1026) and reads everything
  through its server functions from `backend-service`; the browser never
  talks to Elasticsearch. Its pages, features, themes (Astryx, in that repo's
  `src/themes/`) and visual decisions (`DESIGN.md`, `PRODUCT.md`) are
  documented in that repository, not here. Browser API contracts live there
  too (`src/data/contracts`), pinned against this repo's `openapi.json`.
  What this repo still owns for it is the API surface: server-side
  pagination, `/api/v1/campaigns` correlation data, map points, payload
  analysis, reports and the rest of the `backend-service` routes. Report
  downloads, alert acknowledgements and captured-malware downloads require
  the dashboard's own Keycloak-derived `admin` role; anyone without it is a
  read-only viewer. (The feature tour this bullet used to carry described the
  retired in-repo dashboards, the Go dashboard and then `frontend-next`
  (#3749); it is in git history before #3834.)
- **Operational APIs** — `/metrics` exposes Prometheus text metrics for event,
  sensor, ingestion, Filebeat, runtime, dead-letter, and YARA health.
  `/dead-letters` investigates rejected Elasticsearch documents, and
  durable campaign/cluster snapshots in `dashboard-intelligence-archive-v1`
  are readable through the generic index-store route
  `/api/v1/store/intelligence` (there is no dedicated intelligence route
  in the Rust router).
- **Safe payload triage** — `yara-scanner` inventories all mounted Dionaea,
  Cowrie, and script captures without network access or execution. Its results
  enrich `/payloads`, static-analysis reports, risk scores, alerts, and health.
- **Backups** — run `sudo scripts/backup-honeypot.sh`; Elasticsearch uses its
  snapshot API and other named volumes are archived separately. Test and restore
  procedures are in [`docs/analysis/RECOVERY.md`](analysis/RECOVERY.md).
  The nightly unit goes on when a file changes while it is packed (the run
  names it: that copy may end mid-write), fails on every other `tar` complaint
  or an operator-state export that is missing, failed or cut off, and tries once
  more after ten minutes. A run is good only with its `COMPLETE` file
  (`scripts/verify-backup.sh` refuses the others), and the newest good run is
  never removed by retention.
- **Kibana saved objects** (dashboards, visualizations, data views you build
  by hand) live only in Elasticsearch's Kibana saved-objects index — on this
  stack's Kibana 9.5.x that is `.kibana_<n>`, not a bare `.kibana` — so an ES
  reset, migration, or upgrade loses them with no recovery path unless you've
  exported first. Run `scripts/kibana-export.sh` before any ES-affecting
  change (matching `KIBANA_URL` to how you reach Kibana — defaults to
  `http://kibana:5601`, the in-cluster address); restore with
  `scripts/kibana-import.sh`. **Export first, the same way you'd back up
  anything else you'd be upset to lose** — `backup-honeypot.sh` above
  doesn't cover these, only the raw Elasticsearch data.
- **Hard-isolated sandbox** — the optional [`sandbox/`](https://github.com/Xore-Inc/apiary-sandbox/tree/main/sandbox) host setup
  installs KVM/libvirt beside Docker, defines a non-forwarding network, disables
  libvirt's default NAT network, and uses disposable qcow2 overlays. It never
  mounts the Docker socket, host folders, or payloads into a running guest.
  The root-only hash resolver and serial systemd queue accept existing captures,
  deduplicate them by SHA-256, enforce guest/host deadlines, and export only
  bounded escaped JSON summaries to the dashboard's `/sandbox` investigation
  page. The view includes queue health, search, risk, timeout/duration, static
  versus dynamic evidence, ATT&CK behavior, Windows PE forensics, DNS
  query/response evidence, host and guest packet summaries, and sanitized JSON
  export. Content-based routing distinguishes PE executables, DLLs, VBS,
  JScript, batch, PowerShell, shell, Python, PHP, Node.js, ELF, documents,
  archives, and unknown data before selecting a static-only or type-specific
  detonation path. Optional headless Wine execution and allowlisted real-DNS/HTTP(S)
  forensic retrieval remain inside a freshly recreated VM and a host-enforced
  proxy boundary. Authenticated administrators can queue an existing
  captured hash with the payload **Analyze** button through a narrow host-owned
  request spool. Bounded host/guest PCAPs can be downloaded by administrators
  for Wireshark; complete traces, oversize captures, and direct queue control
  remain outside Docker. A libvirt NIC filter prevents MAC spoofing and
  unwanted L2 traffic.
- **analyze.py** — summarize the bind-mounted logs directly on the home server:
  ```bash
  python3 scripts/analyze.py /opt/stacks/apiary/logs --top 20
  ```
- **Kibana** → `https://kibana.<domain>` (Keycloak via the oauth2-proxy gateway). Data views already exist:
  `honeypot-v2-*` and `suricata-*` (time field `@timestamp`) plus
  `dead-letter-honeypot*`, alongside **Arkime
  Sessions** (`arkime_sessions3-*`, time field `lastPacket`). All suricata and
  honeypot events carry `source.geo` / `source.as` — build maps on
  `source.geo.location`. Arkime sessions have country + ASN only (GeoLite2
  Country has no coordinates).
- **Arkime** → `http://<HP_BIND>:19080` — full-packet session search over
  everything Suricata captured on the VPS.
- **TANNER dashboard** → `https://tanner.<domain>` (Keycloak via the oauth2-proxy gateway) — web-attack analysis.
- Dionaea/Conpot write their own JSON into the shared volume for jq/ELK; the
  live dashboard ingests them alongside Cowrie, multipot, HTTP, and Suricata.

## Service health contract (backend-service)

`apiary-backend` (the Rust tier behind every `/api/v1` route) answers two
different questions on two different endpoints. They used to be one endpoint
with a constant answer: `/healthz` returned `{"ok": true, "es": <bool>}`,
where `ok` was literally hardcoded to `true`, so a backend that could not
reach Elasticsearch at all still told its own healthcheck, and anything else
that probed it, that it was healthy. The `#3283` ingest outage would not have
appeared there. Split into:

| Endpoint | Question | Touches Elasticsearch | Non-200 |
|---|---|---|---|
| `/livez` | Is the process up and serving, and can its worker loops write? | **No** | 503 + `unhealthy` (#3719, worker loops only) |
| `/healthz` | Same handler as `/livez`, historical name | **No** | 503 + `unhealthy` (same) |
| `/readyz` | Can it actually do its job? | Yes (2 probes) | 503 + `reason` |

```console
$ curl -s http://backend-service:8081/livez
{"live":true,"built":"2026-09-27T01:46:34+00:00","revision":"3dca4457f1b2c0d4e5a69788796a5b4c3d2e1f0ab"}

$ curl -s http://backend-service:8081/readyz
{"ready":true,"cluster":"green","write_blocked":[]}

$ curl -s -o /dev/null -w '%{http_code}\n' http://backend-service:8081/readyz   # during an ES outage
503
```

`/readyz` deliberately carries **no** `revision`: readiness is about whether
this process can do its job, which is a property of the running container and
not of a build, and the two questions have different answers during a rollback.
The revision belongs to the liveness body, which is the one every probe and
every ops script already reads.

**`/livez` is what the container `HEALTHCHECK` curls, and it must stay that
way.** A probe that can block on Elasticsearch converts that dependency's
outage into a restart loop of a container that was never the problem. The
image's own comment on the `HEALTHCHECK` line says this too. `/healthz` is
kept as an alias because the port-test harness
(`port-tests/lib.sh` in apiary-backend) and the ops scripts
already use that name; it is a rename-with-a-twist, not a rename.

### Worker loops that write files (#3719)

The `ip-enrichment` loop (service `backend-workers_enrichment`) only writes
files, so Elasticsearch says nothing about it. It twice sat `(healthy)` for days while it
could not open a single output (the host directories were left root-owned after a rebuild).
It now registers with `loop_health`, and `/livez` answers **503** with the reasons in
`unhealthy` (the container shows `(unhealthy)`) when

- `OUT_DIR` or `STATE_DIR` is not writable by the worker (it retries every 10 s and says why),
- any sensor's enriched output file is not open (the open is retried every tick, no longer
  abandoned after the first failure), or
- a sensor has had output waiting, or has been unable to persist its offset, for longer than
  `ENRICHMENT_HEALTH_STALE_AFTER` (default `5m`) without one successful write.

A quiet sensor is not a failure: nothing waiting means nothing to time out.

```console
$ curl -s http://127.0.0.1:8081/livez     # inside the worker container, one output unwritable
{"live":false,...,"unhealthy":["ip-enrichment: cowrie: output file is not open"]}
```

### What `/readyz` actually checks

1. **Reachable** — `GET /_cluster/health` answers. This is the check the old
   `es: <bool>` field gestured at; the difference is that failing it now
   produces a 503.
2. **Not red** — red means unassigned primaries, against which reads and
   writes both fail. **Yellow stays ready**: it means unassigned *replicas*,
   which is the ordinary shape of a replicated cluster during a rolling
   restart, and gating on it would mark the backend not-ready on every deploy.
3. **Writable** — no `index.blocks.write` set on any of the index families
   this tier writes to (the list is `es::WRITE_TARGET_FAMILIES` in
   `backend-service/src/es.rs`, `dashboard-*` plus the bundled worker loops'
   own families). This is what catches the flood-stage disk watermark, which
   sets the block on every index at once, and an operator's
   `PUT /<index>/_block/write`.

The response names the blocked indices rather than counting them, and the
`reason` string points at `_cat/allocation` because the endpoint **cannot
tell those two causes apart** — an honest limit, stated rather than papered
over. A *missing* index is not a block: every dashboard-owned index is created
lazily on its first write, so a fresh cluster correctly reads ready.

Both probes run concurrently under a 5s deadline
(`READINESS_TIMEOUT`), shorter than the shared client's 30s, because a probe
that blocks for 30s is indistinguishable from the outage it exists to report.

### What to point at what

- **Docker/compose healthcheck, Traefik, uptime pings** → `/livez` (or
  `/healthz`). Never `/readyz`; see above.
- **Deploy verification, diagnostics, "is ingest actually working?"** →
  `/readyz`, and treat 503 as a real answer, not a transport error. This is
  the endpoint that would have shown `#3283`.
- **"Why is the dashboard empty?"** → `/api/v1/source-health` (the
  per-sensor freshness page). `/readyz` says the backend cannot write; only
  source-health says whether events are arriving.
- **"Why did (or didn't) the dashboard toast?"** → `/api/v1/shell/summary`
  (apiary-dashboard#578): the shell's one read per page. It carries the
  open-alert count (every unacknowledged alert, counted by the store) with
  the bell's words, the caller's toast preferences, and the health
  conditions the toasts announce, derived from the source-health reading
  (shared for 30 s, so open tabs do not recompute it). `conditions: null`
  means source health could not be read; the shell then raises nothing.
- **"Did a slow request reach the backend?"** → the durable request log
  (`dashboard-backend` in Elasticsearch, `status_code: 499`) and
  `apiary_backend_requests_total{status="dropped"}`: a request whose caller
  left before the answer (the dashboard does after 30 s) is recorded with
  its duration since #5000.
- **"Is a dashboard page serving an old snapshot?"** →
  `systemctl status sensor-freshness-watch` on the homeserver. The unit fails
  when a `page-rollup-v1` document or the list of attack sources
  (`dashboard-sources-v1`, #5013) was not renewed for 30 minutes; the reason is
  a `page rollup` or `source rows` warning in the `backend-workers_worker` log.
- **"Has one log of a sensor stopped while the rest keeps coming?"** → the same
  unit (#5222). It judges every kind of Zeek, Suricata, Huginn and honeypot
  event against a limit learned from the 14 days before its last event, and
  reports at once when Zeek says that a log writer ended. A new index family or
  kind field belongs in `KIND_SOURCES` in `scripts/sensor-freshness-watch.py`,
  and in the `apiary_freshness` role in `ops/elasticsearch/security.json`.
- **"Does a decoy that looks healthy still work from outside?"** → the same
  unit (#3478). Before its check it runs `scripts/apiary-decoy-check.py`,
  which asks each enabled decoy one ordinary question at its public port (no
  login, upload or exploit string; each decoy every 40 to 90 minutes, in
  random order, the first time at a random point within 90 minutes, with 30
  seconds at most for one exchange). The watch reports a decoy whose last two checks had no right
  answer, or no event in `decoy-check-v1-*` within 10 minutes, with its name,
  port, what was expected and what came. Those events have an index family of
  their own, so no statistic, alert, model or export reads them. A record goes
  there only when it comes from the sender address and is exactly what the check
  sends to that decoy (for network records: a bare TCP connection record). Any
  other record from that address stays in its usual index, without the address
  as its source. A change of a request or of a sensor's log shape therefore has
  to be made in the pipeline too, or the event stays behind and the watch
  reports the decoy.

  When two answers in a row leave no event, from two different TCP decoys (from
  the one, if a single TCP decoy is enabled), the watch puts
  `/var/lib/apiary-decoy-check/hold` and the sender stops, because the usual
  cause is that our public address changed and the requests would be counted as
  a visitor's. Up to about a dozen requests can go out before that. If the
  address changed: a new version of the `self_ips` secret (the backend and the
  utilities stack both name it), `APIARY_PROBE_IPS` and `ES_HOME_NET` in the
  `honeypot-init` `.env`, then the `elasticsearch-setup` job. Then remove the
  `hold` file. `ES_HOME_NET`, `PUBLIC_IP` and the backend's own list
  (`HONEYPOT_SELF_IPS` or the `self_ips` secret) must name the same addresses,
  IPv6 ones too: an address missing from one of them is located, or counted in
  a chart, as a visitor.

  Switch on, in this order:
  1. Roles: `scripts/es-security-provision.py` from the current
     `ops/elasticsearch/security.json` (without the new index family the
     shipper's writes are refused).
  2. Put the sender's public address in `APIARY_PROBE_IPS` in the
     `honeypot-init` `.env` and run its `elasticsearch-setup` job. The same
     address must be in the backend's `self_ips` secret, which the reporter
     reads too.
  3. `scripts/install-sensor-freshness-watch.sh`, then write
     `/etc/apiary/decoy-check.conf` (root): `target = <public address>` (an
     address, not a name) and `enabled = ssh, modbus`. Add names from `DECOYS`
     in the script as each is proven live. The first checks come at random
     times within 90 minutes.

  Switch off: delete the conf file. Mail, FTP, DNS, printing and SNMP
  are asked too (`mail`, `ftp`, `dns`, `printer`, `snmp`). The mail check gives
  a sender address and stops: it never names a recipient or sends a message,
  so no mail can leave. Not asked: TFTP (69), SMB (445), POP3 and IMAP (110,
  143), the LLM-backed web decoys and the two Elasticsearch decoys.

- **"Which commit is actually deployed?"** → `revision` on `/livez`, plus
  the image label. See below.

### Which revision is deployed (#3315)

The failure this exists for is the one `docs/ARCANE-GIT-SYNC.md` names
directly: a content-change redeploy leaves the dashboard **"green, healthy,
running the old code."** A fresh container id, a passing healthcheck and a
recent image build all say the machinery ran — none of them say this code is
what is running. So both dashboard images carry the git revision they were
built from, and `scripts/verify-deploy.sh` compares it against what you
expect.

**The contract, in one table.** Four surfaces, one value:

| Surface | Where | Read it with |
|---|---|---|
| Backend health body | `{"live":…,"built":…,"revision":…}` on `/livez` and `/healthz` | `curl -s …/healthz` |
| Backend boot log | `revision=…` on the `apiary-backend listening` line | `docker logs … \| grep listening` |
| Frontend static file | `/build.json` → `{"built":…,"revision":…,"source":…}` | `curl -s …/build.json` |
| Both images | `org.opencontainers.image.revision` (with `.source`, `.created`) | `docker image inspect --format '{{ index .Config.Labels "org.opencontainers.image.revision" }}' apiary-backend:latest` |

The health body and `build.json` are small enough to read unfiltered, so
there is nothing to parse here and nothing that needs `jq` — which is
deliberately absent from these hosts (`verify-deploy.sh` uses `python3` for
the same reason).

**Where the value comes from, and what `"unknown"` means.** `GIT_SHA` is a
Docker **build arg**, declared in both Dockerfiles and passed by the stacks'
compose files as `build.args.GIT_SHA: ${GIT_SHA:-}`. The backend compiles it
in (`build.rs` re-exports `GIT_SHA` as `APIARY_GIT_SHA`); the frontend writes
it into `public/build.json` before `npm run build`. Unset is normal and not
an error — you get the literal string `unknown`, never a fabricated revision,
because a plausible-looking wrong answer is worse than no answer. Both tiers
normalize to a bare lowercase hex object name (optional `sha256:` prefix
stripped, 7–64 hex chars) or `unknown`, and both are held to one shared table,
`backend-service/src/revision-corpus.json`, so the two normalizers — different
languages, different CI lanes — cannot drift.

`build.rs` also emits `cargo:rerun-if-env-changed=GIT_SHA`. That line is
load-bearing, not hygiene: cargo caches a build script's output by its inputs
and an environment variable is not one of them unless declared, so without it
the *second* build of an identical tree silently reports the *first* build's
revision — the exact failure this section exists to end, reproduced by the
stamp itself.

**Turning it on.** Nothing repo-tracked writes `GIT_SHA`; the stacks' `.env`
files are root-owned and provisioned outside this repository, and there is no
`.git` on the host to ask (`deploy.yml` rsyncs with `--exclude .git/`). So
the first run after this landed correctly reports **not stamped**. From a
clone you are deploying, one line per stack:

```console
echo "GIT_SHA=$(git rev-parse HEAD)" >> /var/dockge/stacks/honeypot-dashboard-backend/.env
echo "GIT_SHA=$(git rev-parse HEAD)" >> /var/dockge/stacks/honeypot-dashboard/.env
```

followed by the `POST /projects/{id}/build` that a content-change sync does
*not* do. CI (`.github/workflows/containers.yml`) passes `github.sha` for the
one Dockerfile that declares the arg.

**Running the check.** `scripts/verify-deploy.sh` compares the live revision,
the image label, and an expected revision — which it takes from `origin/main`
in a real clone, or from an argument:

```console
# With a clone of apiary-backend beside this one, the full check:
scripts/verify-deploy.sh --repo-root ../apiary-backend --healthz-exec \
  'docker exec $(docker ps -qf name=backend-api_api) curl -sf http://127.0.0.1:8081/healthz' \
  --image "$(docker service inspect backend-api_api --format '{{.Spec.TaskTemplate.ContainerSpec.Image}}')"

# Without one, name the expected revision yourself:
scripts/verify-deploy.sh --behind-days 0 "$(git -C ../apiary-backend rev-parse origin/main)" \
  --healthz-exec 'docker exec $(docker ps -qf name=backend-api_api) curl -sf http://127.0.0.1:8081/healthz'
```

CI keeps an image whose sources did not change (#4995), so the newest image can
carry the revision of an earlier commit. Add
`--same-path backend-service` to accept that when
the sources are the same in both commits.

The dashboard (Xore-Inc/apiary-dashboard) carries its revision in the image
label `org.opencontainers.image.revision` (`docker image inspect` of the
digest `dashboard_dashboard` runs). `--healthz-url` works for any endpoint whose JSON body
carries `revision`.

Exit codes are the point, and are deliberately three-valued: **0** the
deployed revision matches; **1** a finding (missing, unstamped, malformed, or
stale past `--behind-days`); **2** *could not tell* — an unreadable body or an
image that is not on this host. An unreadable answer must never read as a
stale deploy, which is why 2 is not 1. Add `--image` to check a label against
the running container, which catches the commoner variant where a
`compose up` recreated from an older image than the one whose label you just
read. The lag check measures the age of the *commit*, not of the container, so
it survives a container that has been up since before the merge it is missing
— but it needs a clone to measure against, hence `--behind-days 0` for the
clone-less form.

`diagnostics.yml` runs it in `--warn-only` mode in its own "Deployed
revision" section, against `$GITHUB_SHA`: the home runner has no clone to
measure against, so the section degrades to "is the running revision the
current tip of `main`" and says so in the report. Its exit 2 is still
reported as **could not tell**, not as a pass.

## Upstream threat knowledge: CVE and ATT&CK lists (#4076, #4339)

`vulnerability.id` and `threat.*` are written only for ids found in the
knowledge indices (`apiary-knowledge-attack-v1`, `apiary-knowledge-cve-v1`),
which `Xore-Inc/apiary-analysis:feeds/upstream-knowledge-sync.py` fills from the official sources:

| Source | Upstream | Pinned by | Licence |
|---|---|---|---|
| `mitre-attack` | `mitre-attack/attack-stix-data`, STIX 2.1, Enterprise + ICS + Mobile | `--attack-version` (default 20.1) | MITRE ATT&CK Terms of Use |
| `cvelistV5` | CVE Program `CVEProject/cvelistV5` release "all CVEs at midnight" | `--cve-release` (default newest) | CVE Terms of Use |
| `cisa-kev` | CISA Known Exploited Vulnerabilities catalog | its `catalogVersion` | CC0 1.0 |
| `nvd` | NVD API 2.0, CVSS for the ids the telemetry has seen | fetch date | NVD terms of use |
| `epss` | FIRST EPSS daily scores (exploit probability + percentile per CVE) | score date | FIRST EPSS usage terms |
| `urlhaus`, `threatfox`, `malwarebazaar` | abuse.ch recent exports, into `apiary-knowledge-ioc-v1` | fetch time | abuse.ch terms (fair use; needs an Auth-Key) |

Each fetch lands in `/var/lib/apiary/knowledge/upstream/<source>/<version>/`
with a `manifest.json` (source, version, upstream release, retrieval time,
URLs, SHA-256 per file, licence), and `<source>/current` is switched only
after a complete, verified fetch (rollback: point `current` back and re-run
`load`). `load` writes the current versions, removes rows of older ones,
stores each manifest in `apiary-knowledge-meta-v1` and re-executes the enrich
policies. The Exploits view shows the loaded versions; every enriched document
records the versions that validated it (`apiary.enrichment.*_version`).

```sh
# homeserver, as xore, in a checkout of apiary-analysis (internet, no ES)
python3 -I feeds/upstream-knowledge-sync.py fetch --root /var/lib/apiary/knowledge
# on the ES client network, as apiary-knowledge-sync (no internet)
sudo docker run --rm --network apiary-es -v /etc/apiary/es-ca/ca.crt:/ca.crt:ro \
  -v /etc/apiary/es-clients/apiary-knowledge-sync.curlrc:/rc:ro -e ES_CURLRC=/rc -e ES_CA=/ca.crt \
  -v /var/lib/apiary/knowledge:/k:ro -v "$PWD/feeds":/s:ro python:3.12-alpine \
  python -I /s/upstream-knowledge-sync.py load --root /k
# NVD CVSS for the CVEs seen: list them (ES), fetch (internet), load again
... observed --root /k --out /k/observed-cves.txt
python3 -I feeds/upstream-knowledge-sync.py fetch --root /var/lib/apiary/knowledge --sources nvd --nvd-ids /var/lib/apiary/knowledge/observed-cves.txt
```

A knowledge update changes nothing already indexed: re-run the documents
through `geoip-honeypot` (an update-by-query with the pipeline, snapshot
first) to apply it to older data. The schedule, EPSS, the IOC sources and the
freshness alarm are in "Upstream feeds" below.

## Upstream feeds: schedule, YARA, Sigma, freshness (#4339)

Fresh upstream rules and knowledge first; custom rules only for gaps.
`Xore-Inc/apiary-analysis:feeds/install-upstream-feeds.sh` of `Xore-Inc/apiary-analysis` (homeserver, re-run after a `git pull`;
the copies in this repository are older and are not installed any more; replaced files kept as `*.bak-feeds-<ts>`) installs the scripts under
`/usr/local/libexec/apiary-feeds`, builds the `apiary-sigma` image (pySigma +
Elasticsearch backend, hash-pinned wheels, `Xore-Inc/apiary-analysis:sigma-image/`) and four timers (the fourth,
`apiary-reputation-lookup`, is described under "Reputation feeds and lookup services"):

| Timer | When | Does |
|---|---|---|
| `apiary-feeds-daily` | 05:20 UTC | KEV, EPSS, MITRE release check (fetches only a new attack-stix-data release), abuse.ch exports, YARA-Forge; YARA build + activate; load into ES |
| `apiary-feeds-weekly` | Sun 03:10 UTC | cvelistV5, NVD CVSS for the CVEs seen, Elastic / signature-base / ReversingLabs YARA, SigmaHQ; Sigma build + activate; YARA build + activate; load |
| `apiary-sigma-run` | every 15 min | the active Sigma queries over the newest event window, hits into `apiary-detections-v1` |

Downloads are checked where upstream offers it: GitHub release assets
(YARA-Forge, SigmaHQ, attack-stix-data, cvelistV5) against GitHub's SHA-256
digest, the three rule repositories without releases are pinned to the
branch's commit (codeload tarball, SHA-256 recorded), KEV by its count. EPSS
and abuse.ch publish no checksum; their SHA-256 is recorded and the content
parsed and range-checked before `current` moves. Hosts are allowlisted, HTTPS
only. Nothing is pulled from any other host.

**YARA** (`Xore-Inc/apiary-analysis:feeds/upstream-rule-feeds.py`, `/var/lib/apiary/rules`): YARA-Forge
(`extended` package), Elastic protections-artifacts (Elastic License 2.0),
signature-base (DRL 1.1, only rules YARA-Forge does not already ship and none
its QA marks broken), ReversingLabs (MIT, same rule), the scanner image's own
rules and `apiary/custom`. Every rule keeps `author`, `apiary_source`,
`apiary_upstream`, `apiary_version` and `apiary_license` meta; each source is
its own YARA namespace. The build runs in the scanner image with no network
(the scanner's own yara), quarantines a rule that does not compile, runs the
whole set over the benign set (2,377 ELF/PE files from `/usr/bin`, `/usr/sbin`,
`/usr/lib64`, the CAPE analyzer kit without its dual-use tools, NVIDIA's Wine
DLLs) and quarantines every upstream or custom rule that fires (the image's own
classifier rules are reported, not removed), checks that the WannaCry sample
`ca076102...7354` is matched by an upstream rule, and writes
`yara/releases/<version>/` (sources per namespace, `rules.yarc`,
`rules-meta.json`, `quarantine.jsonl` with the reason per rule,
`skipped.jsonl` for duplicates). `yara-activate` switches `yara/current`
atomically and keeps `yara/previous`; the scanner (`hp-yara-scanner`, mount
`/var/lib/apiary/rules/yara:/feeds:ro`) resolves `current` on every pass and
rescans samples scanned with another release. Each match in `results.json`
carries `match_details` (namespace, source, author, licence, version).

```sh
sudo python3 -I /usr/local/libexec/apiary-feeds/upstream-rule-feeds.py yara-rollback --root /var/lib/apiary/rules
python3 -I feeds/upstream-rule-feeds.py yara-coverage --root /var/lib/apiary/rules --sample <file>
```

**Sigma** (`Xore-Inc/apiary-analysis:feeds/sigma_feeds.py`): SigmaHQ `core+` and the emerging-threats
add-on (DRL 1.1), converted with pySigma's Lucene backend to the event fields we
have: webserver/proxy to Zeek http and Traefik, dns to
Zeek dns, `product: zeek` rules to their Zeek log, firewall to Zeek conn, Linux
process_creation to cowrie's `process.command_line`. A rule whose field has no
counterpart, or that pySigma cannot convert, is quarantined with the reason; a
log source we do not collect (Windows endpoint telemetry) is "not applicable".
`apiary-sigma-runner` (reads the event indices, writes `apiary-detections-v1`
only) stores one document per rule and event (`rule.*` incl. ATT&CK ids and
licence, `event.index/id`, `session.id`, `source.ip`, an excerpt); detections
older than 90 days are removed. Wildcard matches are case-sensitive on keyword
fields (Lucene), unlike Sigma's default.

Zeek's own fields lie in one `flattened` field. It finds exact values, but a
wildcard on one of its keys searches every value of the event, a regular
expression matches nothing and an address range is compared as text, all without
an error (#5128). The ingest step `apiary-zeek-fields` therefore copies the
fields the rules search into `zeek_kw.*` (`zeek_kw.schema` is 2 or more on such
an event), and the queries read those. A rule that would need a pattern, range
or network in a flattened field is quarantined. To let a rule search another
Zeek field, add it to `zeek_copy_properties` and to the step's `fields` in
`elasticsearch-setup.sh` and to `ZEEK_COPY` in `sigma_feeds.py`, then deploy in
this order, so that no event is missed:

1. Run `elasticsearch-setup.sh`: mapping and ingest step.
2. Give the stored events the copies. This runs only that one step:
   `POST zeek-v1-*/_update_by_query?pipeline=apiary-zeek-fields&conflicts=proceed&wait_for_completion=false`
   with a query for events of the logs the rules read and `zeek_kw.schema` below
   the new number. Follow it with `GET _tasks/<id>`.
3. Install and activate the new rule release.
4. Count, then mark: `upstream-rule-feeds.py sigma-recheck --root
   /var/lib/apiary/rules --days 60`, then again with `--apply --account NAME`,
   which writes who, what, how many and the result to
   `/var/lib/apiary/rules/sigma/actions.log`. A stored detection whose event no longer matches gets `detection.withdrawn_at` and a
   reason; it stays stored, and the API leaves it out. The newest missed ones are
   added, up to 500 per rule.

**Custom rules only for gaps.** Before the local-LLM `rules-yara` job
(`Xore-Inc/apiary-analysis:ghidra/worker/llm_rules.py`, model from
`GPU_QUEUE_RULES_MODEL`) creates a rule, the sample is checked
against the active set (`yara_coverage`). A match is linked in the result and
nothing is generated. Otherwise the rule must compile, match its sample, hit no
benign file and not repeat an active rule's logic (`write_custom_yara`), and
goes to `/var/lib/apiary/rules/custom/` with its provenance (`sample_sha256`,
`generated_by`, `coverage_release`). Each build flags a custom rule for
retirement (`custom_retire` in the manifest, `retire` in `rules-meta.json`) once
an upstream rule matches its sample. The Sigma equivalent for the #4146 run
report is `sigma_coverage` / `write_custom_sigma` (evaluates the SigmaHQ rules
of the events' log source on the run's events; the custom rule must fire on its
own run and on no other run). A Sigma rule the report job
offers (it passed the linter and the run/baseline gate, #4417) goes through that gate
too: inside the sigma container, `sigma_lint.py` calls `write_custom_sigma` and the rule
lands in `/var/lib/apiary/rules/custom-sigma/<id>.yml` with `apiary_source`, `generated_by`,
`run`, `generated_at` and `coverage_release`. A rule an upstream SigmaHQ rule already
covers is still offered, but not written (its `custom.reason` says so). The directory
belongs to the sigma image's uid (`install-analysis-host.sh` creates it); the next
`apiary-feeds-run.sh daily` build picks the files up (`load_rules` reads `custom-sigma/`).

**IOC sources.** abuse.ch serves URLhaus, ThreatFox and MalwareBazaar exports
only with an Auth-Key since 2026-10-21. Put it in `/etc/apiary/abusech-auth-key`
(root, 0600); without it the three sources are recorded as `disabled` (listed,
not alarmed). Rows land in `apiary-knowledge-ioc-v1`.

**Reputation feeds and lookup services (feeds-2, #4339).** `Xore-Inc/apiary-analysis:feeds/upstream-reputation-feeds.py`
(installed beside the others; units `apiary-reputation-lookup.{service,timer}`, every 15 min).

*Feeds* (downloaded by the daily run into `upstream/<source>/<version>/`, each with a
manifest: source, version, retrieval time, URLs, SHA-256 per file, licence/terms;
the five newest versions are kept; an unchanged upstream is a sync, not a new version):

| Source | What | Verdict | Terms recorded |
|---|---|---|---|
| `feodo-tracker`, `sslbl` | abuse.ch botnet C2 IPs, JA3 and certificate SHA-1 blacklists (sent with the abuse.ch Auth-Key) | malicious | abuse.ch (CC0, fair use) |
| `spamhaus-drop` | DROP (EDROP is merged into it; `edrop.txt` is fetched to record that) | malicious | Spamhaus DROP terms |
| `spamhaus-asndrop` | ASN-DROP: whole networks by AS number (rows of type `asn`, read by `/api/v1/reputation?asns=`) | malicious | Spamhaus DROP terms |
| `firehol-level1`, `et-compromised` | aggregated attackers, ET compromised IPs | malicious | FireHOL / ET Open (BSD) |
| `blocklist-de`, `cins-army`, `dshield`, `tor-exit` | reported attackers, CI Army, DShield blocks, Tor exits | suspicious | each list's terms (DShield CC BY-NC-SA) |
| `openphish` | community phishing URLs and their hosts | malicious | OpenPhish community terms |
| `misp-circl`, `misp-botvrij` | detection-worthy (`to_ids`) indicators of the recent MISP OSINT events; the event is the indicator's "pulse" | suspicious | CIRCL / Botvrij.eu terms |

Rows go to `apiary-knowledge-ioc-v1` (typed keys `network` (ip_range), `sha256`, `domain`,
`ja3`, `cert_sha1`). A row that covers a private range or one of the fleet's own addresses is
dropped at fetch time. Four enrich policies (`apiary-ioc-ip-v1` is a *range* policy, so a
blocklist CIDR matches every address inside it) feed the ingest pipeline
`apiary-reputation-enrich`, called by `geoip-honeypot`: an event whose source address,
payload SHA-256, JA3 or TLS certificate is listed carries ECS `threat.enrichments`
(`indicator.*`, `matched.{field,atomic}`, `feed.{name,version,kind,verdict,score}`, MISP/OTX
`indicator.pulse`) and the roll-up `apiary.reputation.{level,sources,count}`.
A lookup answer past its `expires_at` when the event is stored is never taken for a
current one (#5521, policy `apiary-reputation-v2`). A warning stays on the event,
marked and dated: `feed.state: outdated`, `feed.outdated_verdict` (no `feed.verdict`)
and `feed.expires_at`, and in the roll-up `apiary.reputation.outdated.{level,sources,count}`.
`apiary.reputation.{level,sources,count}` beside it hold current answers only (so a
count of `level: malicious` takes no outdated one), and no `benign` level is written
over an outdated warning. An outdated "clean" answer is left out. "Past" is judged when the
event is tagged (`apiary.reputation.judged_at`), and an expiry that cannot be read counts as
past.

An event keeps what was known when it was stored (#5655). A later run of the default pipeline
over a stored event (a worker's `_update_by_query`, an `_update`, a backfill through
`geoip-honeypot`) leaves its reputation tags as they are and adds none, also for an address
that was written after it was stored. To judge stored events again by today's lists and
answers, name the pipeline in the call, which also keeps the default pipeline out of that run:

```
POST <index>/_update_by_query?pipeline=apiary-reputation-enrich
{"query": {"term": {"source.ip": "203.0.113.9"}}}
```

The reputation
pages differ here: their level counts an outdated warning and says it is outdated.

A list is replaced only by a whole and believable answer. A MISP refresh in which one
event of the manifest could not be read publishes nothing (the version in use stays
and ages; what was read is cached for the next run). A maintained list
(`spamhaus-drop`, `spamhaus-asndrop`, `tor-exit`) that suddenly loses more than a
third is refused until the same entries are missing again 12 hours later. A web
address longer than 2048 bytes is left out and counted (`url_too_long`), never cut.

*Lookup services* (AbuseIPDB, OTX, CrowdSec CTI, GreyNoise Community, VirusTotal public,
Hybrid Analysis, MalShare, Pulsedive, URLScan, Shodan InternetDB). Each turns on when its
key file exists (`/etc/apiary/{abuseipdb,alienvault,crowdsec,greynoise,hybrid,malshare,pulsedrive,urlscan,virustotal}-api-key`,
root 0600; InternetDB needs none; PhishTank is not used, it no longer takes registrations).
Rules the code enforces (`Xore-Inc/apiary-analysis:feeds/tests/test_upstream_reputation_feeds.py`):

* only IP addresses, SHA-256 hashes and (for OTX, VirusTotal, Pulsedive, URLScan) domains
  are sent; there is no code path that uploads a sample or submits a URL: only the read
  endpoints exist (VirusTotal GET `/ip_addresses|files|domains`, URLScan GET `/search`,
  Hybrid Analysis GET `/overview`, MalShare `details` (never `getfile`), Pulsedive
  `indicator.php` (never `analyze.php`));
* never a private or reserved address, one of the fleet's own addresses
  (`/etc/apiary/feeds-own-ips`, written by the installer from the stacks' `.env`), or one of
  the fleet's domains (`/etc/apiary/feeds-own-domains`), checked at queue time and again at
  the call; ES-side candidate selection applies the same files;
* queued: source addresses (the busiest and, page by page, the quiet ones), captured payload
  hashes, decoy DNS names, the literal address in a captured download URL, and the public
  addresses sandbox runs carry or contacted. For the last, a first step on the host, without
  network, reads the result files and writes only addresses, counts and file times to
  `observed/sandbox-addresses.json`; a run that contacted more than 20 addresses adds none of
  those. An indicator whose expired answer was a warning goes first when it is seen again,
  the most recently seen first, on at most a third of the service's budget;
* cache in `/var/lib/apiary/knowledge/reputation/lookups.sqlite` with a TTL per source (2 d to
  14 d; "not found" is cached too), a persistent queue per provider ordered by event count
  (a captured payload hash outranks a scanner), a budget per provider below its free limit
  (AbuseIPDB 500/day, VirusTotal 480/day and one call per 15.5 s, GreyNoise 40/week, CrowdSec
  100/month at most 4 a day (the free key is 120 a month, #4468), Pulsedive 40/day, URLScan 150/day, ...), pacing, exponential backoff on 429/5xx/timeouts
  (Retry-After honoured, seconds or a date, counted from the answer; an exhausted day stops the
  provider until the next UTC day), and no retry
  of a rejected key until its file changes; a provider whose budget is spent shows `unchanged`
  with "quota used up ... lookups resume <date>" (or, when the provider refused with allowance
  left, without a date) instead of `failed` (the freshness alarm only
  fires on a lookup service that fails with budget left);
* a key is read from its file and placed in one request header (or, for MalShare and Pulsedive,
  which accept nothing else, the query string of one HTTPS request, never followed through a
  redirect); never in argv, logs, status files or error text.

`python3 -I /usr/local/libexec/apiary-feeds/upstream-reputation-feeds.py validate` makes one
harmless call per key (account/quota endpoint or a lookup of 8.8.8.8) and prints valid / invalid /
rate-limited per provider, never a key. Results are exported to `reputation/export/*.jsonl` and
loaded into `apiary-knowledge-reputation-v1` (one row per provider and indicator, with the
verdict, the provider's summary, OTX pulses, version and look-up time). The quota used appears
in each lookup service's freshness row (`quota`, GET `/api/v1/feeds`) and in the dashboard
panel; lookup services have a 6 h window, so a pass that stops running trips the stale alarm.
`GET /api/v1/reputation?ips=&hashes=&domains=` returns every source's entry per indicator; the
sources list, the IOC catalog (hash and domain rows), the source (IP) pages and the IOC pages
show it.

*Does a warning still matter? (#4706).* The verdict of a source is never changed or aged.
Beside it, `relevance` on `GET /api/v1/reputation` says whether the warnings are current, due for
review, withdrawn or not clear, with the reasons, the last sighting, the next review and the
version of the rules and settings. It is worked out on every read and stored nowhere, so kept
reports stay as they were, and nothing blocks or raises an alert from it.

| Time | Where it comes from | Renews a warning |
|---|---|---|
| seen | the source's own last sighting (`seen_at`, `last_seen`), or our sensors' newest event about it | yes |
| published | the newest report about it (`published_at`) | no |
| asked / loaded | our look-up or the list's load | no |
| recheck | the end of the cached answer: ask again. The warning goes on | no |
| withdrawn | a maintained list took it off | ends that list's warning |

The review windows are settings (Settings, Behavior): 30 days for addresses, 90 for domains and
download addresses, none for checksums; 0 means never. `spamhaus-drop`, `spamhaus-asndrop` and
`tor-exit` are maintained lists: they take an entry off when it is no longer true, so being
listed counts as current. What they take off is copied to `apiary-knowledge-ioc-ended-v1` for 90
days. Every other list drops its entries by age, which withdraws nothing. No provider sends an
end date of its own today.

**Sandbox Suricata (#4369).** The homeserver runs Suricata only over the
sandbox runs' own captures ([`sandbox/ids/sbx_ids.py`](https://github.com/Xore-Inc/apiary-sandbox/blob/main/sandbox/ids/sbx_ids.py), the same pinned
`base-suricata` image as the VPS, no network, no capabilities; see
[`docs/sandbox/README.md`](https://github.com/Xore-Inc/apiary-sandbox/blob/main/docs/sandbox/README.md), "Suricata over the run capture"). Its ruleset is
`suricata-update` with the VPS's sources plus [`sandbox/ids/sandbox.rules`](https://github.com/Xore-Inc/apiary-sandbox/blob/main/sandbox/ids/sandbox.rules), run by
the daily feeds run (`sandbox_ids_rules`), tested with `suricata -T` and activated
as `/var/lib/apiary/rules/suricata-sandbox/releases/<UTC stamp>-<sha12>`
(`current` points at it; five kept); its freshness row is `suricata-sandbox`
(36 h). Each run's `ids.ruleset.version` names the release that produced its
alerts. By hand: `sudo python3 -I /usr/local/libexec/honeypot-sandbox/ids/sbx_ids.py update-rules`.

**Suricata ET Open** on the honeypot traffic runs on the VPS only:
the `vps-suricata_rules-refresh` swarm task (#3595) runs `suricata-update`
every 6 h and live-reloads Suricata over its unix command socket
(`suricatasc -c reload-rules`; its limit is 1536M for the reload; the Compose
rollback `hp-suricata-rules-refresh` uses SIGUSR2), and writes
`logs/suricata/feeds/rules-refresh.json`, which the daily, weekly and 15 min
Sigma runs turn into the `suricata-et-open` freshness row (the daily copy alone
let the row age past its 18 h window every day, #4403).
`suricata-update` keeps the cached copy of a source it cannot download and
exits 0, so the refresh script reads its output: a run with a failed download
is `failed`, `last_error` names the source, and `updated_at` stays put until
every source downloads again, so the freshness alarm fires after 18 h (#5432).
The stack mounts the host's CA bundle for this task, because the VPS endpoint
proxy re-signs GitHub's TLS (`tgreen/hunting`; see #4929).

**Freshness.** Every source writes `status/<source>.json` (`synced_at` moves on
success only, `status`, `last_error`, its own `stale_after_hours`: 36 h for the
daily sources, 204 h for the weekly ones, 18 h for Suricata, 2 h for the Sigma
run); `load` copies them into `apiary-knowledge-meta-v1`, which the backend's
source health and `/readyz` detail and the dashboard read.
`.github/workflows/feed-freshness-watch.yml` (hourly, deploy runner) opens one
`feed-stale-alarm` issue while a source is past its window and closes it when
it is fresh again; `scripts/pcap-flow-watch.py` does the same for PCAP
(`pcap-flow-alarm`, #4353).

A 36 h window means one missed daily run is enough to alarm, so a single
stalled connection or CDN 5xx must not cost the day: the feed downloads
(`upstream-reputation-feeds.py fetch`, the abuse.ch exports in
`upstream-knowledge-sync.py`) retry a transport error or a 429/5xx up to 3
times within the run (120 s per attempt, 30 s then 60 s pause; a 4xx such as a
refused key is not retried). Each retry is a `attempt N/3 failed (...)` line in
the unit's journal (#4632 spamhaus-drop timeout, #4571 urlhaus 502).

The URLhaus export is over 60 MB and the server often closes the connection before
its end (#5466). The download is then continued from the last byte, only when the
server confirms the same version (strong `ETag`, `If-Range`); else it starts again,
at most three times and at least 5 minutes apart, within 45 minutes. An export that
is not complete is not used. The journal has one line per request with the bytes
and seconds. A source
that is still stale after that is a real upstream or egress problem: check its
`last_error`, then fetch it alone, e.g.
`sudo python3 -I /usr/local/libexec/apiary-feeds/upstream-reputation-feeds.py fetch --root /var/lib/apiary/knowledge --sources spamhaus-drop`.

## Live compose drift check (#4264)

`scripts/live-file-drift-check.py` compares the compose files that are live on
the VPS (`/root/vps/docker-compose.yml`) and on the homeserver (every Arcane
project/compose sync, `/var/dockge/stacks/<project>/...`) with the same path on
the sync's branch of `Xore-Inc/APIARY` (read from GitHub, not from a local
checkout), byte for byte as sha256. It never prints or uploads a file's content;
the report has names, short hashes, sizes and counts of differing lines.

A difference is **drift** only when the repo file has been on the branch for
longer than the grace (24 h, `LIVE_DRIFT_GRACE_HOURS`): merging does not deploy,
so a file that changed hours ago is listed as `pending deploy`, not alarmed. A
required file (the VPS compose) that cannot be read is an alarm too: a check
that cannot read is not a healthy one. A stack whose directory has no compose
file at all (retired stacks keep only an `.env`) is listed, not alarmed. Swarm
stacks have no file on disk and are not compared.

For a drifted file the report also says which version the live one is, from the
last 20 commits that touched it: an earlier version (install it), one newer than
a module's pin (move the pin in `modules/lock.json`), or none of them (changed on
the host).

Drift opens one issue labelled `live-file-drift-alarm` (and `ops`), appends a
comment when the state differs from the newest report of its own (so a state that
comes back is reported again), and closes it when nothing drifts. Only a
complete run closes it: a run that could not read the list of stacks or of host
files, or that was narrowed with `--vps-only`, `--no-host-files` or an ignore
list, names what it did not check and leaves the issue open. A list that cannot
be read opens the issue by itself. `apiary-live-file-drift-check.timer` runs it every six hours on the
backup host (ssh to both hosts, the Arcane key at
`~/.config/apiary/arcane-api-key`, a logged-in `gh`):

```bash
sudo scripts/install-live-file-drift-check.sh        # re-run after a git pull
scripts/live-file-drift-check.py --dry-run           # report only, no issue
scripts/live-file-drift-check.py --vps-only          # no Arcane key needed
```

Installed host files (#4418) are watched the same way: every row of
`scripts/host-files.manifest` (host, live path, repo path on `main`, or `owner/name:path` for a file
of a module repository, read at the commit `modules/lock.json` pins) is compared
by sha256, so a worker, libexec script, sandbox host file or systemd unit that was
installed from an older commit (or edited in place) shows as drift after the 24 h
grace. For a module's file the grace starts when the pin brought the new content.
Add a row when an installer starts putting a new file on a host; files that
are rendered or host-local (the WireGuard mount drop-ins, `honeypot-log-mounts`,
the unsloth unit) stay out. `--no-host-files` skips them. To clear one: diff it,
bring a correct live edit into `main` through a PR, otherwise back the live file up
(`.bak-<issue>-<UTC timestamp>`) and install the repo file with its installer.
A merge runs no installer, which is why these files fall behind:
`git grep -l <file name> -- '*install*.sh'` names the one to run.

Clearing drift: decide per file which side is right. Repo behind live: port the
live change through a PR. Live behind repo: VPS, back the file up with a
timestamp and copy it in, then `docker compose up -d` (it recreates only what
changed); homeserver, sync the project in Arcane and redeploy it. Known,
accepted differences go in `LIVE_DRIFT_IGNORE` in
`/etc/default/apiary-live-file-drift-check`; while that list matches a watched
file, the alarm issue is not closed by itself.

The watches share one rule (`scripts/lib/watch_outcome.py`): a run is right,
wrong or incomplete, and only a complete and right run gives the all-clear. A
stored time the sensor check cannot read (no text, or no offset) is reported for
that sensor or page and fails the run.

## Alarms for routes, services and hosts (#4987, #4999)

A public route that stops answering, a systemd service that keeps failing and a
host that goes silent each open one `ops-alarm` issue, which closes itself. How it
works and how to give a service an alarm: [`ops/alarms/README.md`](../ops/alarms/README.md).

Host basics (security updates, file integrity, malware scan, password rules):
[`ops/host-baseline/README.md`](../ops/host-baseline/README.md). SSH and bans:
[`ops/ssh/README.md`](../ops/ssh/README.md). When something looks wrong:
[`INCIDENT-PLAN.md`](INCIDENT-PLAN.md).

## Sensors send too much

Every five minutes `apiary-watch@sensor-upload` adds up what the sensors'
containers have sent. Above a set amount in several runs in a row it opens a
`sensor-upload-alarm` issue, which closes itself. Both values are private, in
`/etc/apiary/sensor-upload.conf` on the homeserver (root:xore 0640):
`SENSOR_UPLOAD_MAX_MBIT` (5 to 40, above the ceiling) and `SENSOR_UPLOAD_RUNS` (2 to
6). The ceiling's own rate is `UPLINK_SHARE_KBIT` (500 to 10000) in
`/etc/apiary/uplink-share.conf` (root 0600), applied with
`sudo systemctl reload home-uplink-share`. A missing value is named in the unit's
journal and replaced by one this host makes up and keeps. To see which sensor it is, and whether the ceiling for
endless answers is in place, on the homeserver:

```bash
journalctl -u apiary-watch@sensor-upload.service -n 20
sudo /usr/local/libexec/apiary-home-uplink-share status   # class 1:10 with its rate, one filter per port
```

- The class is missing: `sudo systemctl restart home-uplink-share.service`.
- The sensor is in `homeserver-uplink-share.txt` and the class is there: the limit
  does not match its traffic; compare the filter's port with the published one.
- Another sensor: give it a limit of its own, or a row in that list, and install it
  with `sudo ops/firewall/install-host-guards.sh homeserver`. Until then
  `scripts/honeypot-pause.sh` stops it.

## Disk space monitoring

`hp-disk-space-monitor` (`arcane/home/honeypot-utilities/analysis/disk-space-check.sh`)
polls `df` on the bind-mounted host paths in `DISK_CHECK_PATHS` (default:
`honeypot-logs=/logs:honeypot-state=/state:dionaea-payloads=/dionaea-lib`)
plus Elasticsearch's own data volume over HTTP (`_cat/allocation`), and
writes a warning line to `/logs/diagnostics/disk-space.json` whenever a
checked filesystem's free space drops below `DISK_WARN_PERCENT_FREE`
(default 15%). Filebeat ships those lines under
`event.module:disk-space-check`.

**#2707: alerts are grouped by physical filesystem, not by bind-mounted
path.** `honeypot-logs` (`/logs`) and `honeypot-state` (`/state`) are both
bind-mounts of the same host directory tree
(`/opt/stacks/apiary` on the home server), so a low-free-space condition on
that one filesystem used to fire one near-identical WARNING line per bind
mount. The monitor now reads the backing device from `df -Pk`'s first
column, groups every checked path that shares a device into a single
alert, and names the largest of the grouped paths (by `du`) as
`top_contributor` so a real spike points straight at a directory instead
of leaving an operator to compare N identical percentages by hand. Shape:

```json
{
  "@timestamp": "2026-08-30T12:00:00Z",
  "event": {"module": "disk-space-check", "category": "host"},
  "disk": {
    "source": "/dev/sda1",
    "labels": "honeypot-logs,honeypot-state",
    "percent_free": 8,
    "available_kb": 1234567,
    "total_kb": 20000000,
    "top_contributor": {"label": "honeypot-logs", "path": "/logs", "used_kb": 15000000}
  },
  "level": "warning"
}
```

`elasticsearch-data` alerts (from `_cat/allocation`, since `es-data` is a
stack-private volume never bind-mounted cross-stack) are unaffected --
there is only ever one of them per check.

## Stopped containers and `hp-docker-hygiene` (#3658, #3841)

`hp-docker-hygiene` (`arcane/home/honeypot-utilities/analysis/docker-hygiene.sh`)
removes stopped containers 5 minutes after it starts and weekly after that
(plus an age-bounded dangling-image prune). A stopped container is removed
unless it is protected by one of two labels:

| Label | Set by | Effect |
| --- | --- | --- |
| `com.docker.compose.project` | Compose, automatically | Never removed (#3658). A stopped compose service is still part of its stack. |
| `apiary.hygiene=keep` | You, at `docker create` / `docker run` time | Never removed (#3841). The opt-out for containers made outside Compose. |

The value must be exactly `keep`; another value, or no value, does not opt
out. Labels cannot be added to an existing container: to protect one,
recreate it with `--label apiary.hygiene=keep`. A container made with
`docker create` and meant to be started and stopped by hand (a benchmark
Ollama, a rollback copy kept for a few days) needs the label, or the next
hygiene pass deletes it together with its writable layer.

```bash
docker create --name my-benchmark --label apiary.hygiene=keep ...
```

The pass lists the stopped containers (`created`, `exited`, `dead`) and the
two protected sets, then deletes the difference with `DELETE
/containers/{id}` (no force, no volume removal). It does not use `POST
/containers/prune` because prune cannot express "skip the compose label or
the keep label": repeated `label!` values are ANDed, so
`label!=[compose, keep]` only spares a container that carries both. If any
of the three listing requests fails, the pass removes nothing and says so in
the log. The log line to look for is
`docker-hygiene: containers: N removed, K kept (apiary.hygiene=keep), M kept (compose-managed), F failed`.

`HYGIENE_SCOPE_LABEL=key=value` (unset in the stack) restricts the removal
candidates to containers that also carry that label. It exists to exercise
the real script against throwaway containers.

## Pausing decoys to free the host (#3135, #3590)

When a benchmark or training leg needs more headroom than the homeserver has,
pause the decoy stacks, run the leg and resume them. Paused means scaled to 0,
which frees RAM as well as CPU. `docker pause` is not an option: a frozen task
fails its healthcheck, and swarm replaces it.

```bash
ops/swarm/stackctl.py pause <stack> [stack...]   # gate first, then scale to 0
ops/swarm/stackctl.py pause-status               # what is recorded
ops/swarm/stackctl.py resume                     # reverse order, verified, gate last
```

- **The classification lives in the stack file.** Each service has
  `deploy.labels` `apiary.pause: safe|unit|never` plus `apiary.pause.reason`.
  The default is deny: a missing label fails the stack lint, and `pause`
  refuses the stack. The pause unit is the whole stack, ordered by an optional
  `apiary.pause.order`. `apiary.probe: tcp:PORT|http:PORT/path` is the resume
  probe.
- **What may be paused:** a sensor whose only job is to answer an attacker. The
  capture pipeline, datastores, the identity tier, the dashboard and its
  backend, the host watchdogs and TANNER (the event sink of other sensors) are
  `never`. The stacks of the GPU (`llm`, `ghidra`) are `unit`, for the
  benchmark that needs the card.
- **The gate is the stack's Arcane GitOps sync.** Every sync run redeploys the
  stack file's replica count. `pause` turns the sync's `autoSync` off first and
  `resume` restores it last. A run already in flight is not stopped by that,
  and turning `autoSync` on starts one at once (seen live), so `pause` keeps
  re-asserting 0 until the services stay there for 45 s. `stackctl.py deploy`
  refuses a paused stack.
- **Interlock:** `pause` refuses while a cold-run pattern (`sweep_extra.sh`,
  `record_baseline.py`, `coldrun.sh`, ...) runs on the homeserver. The workers of
  a cold run stay governed by `STOP_WORKERS=1` and the restore trap in
  `Xore-Inc/apiary-analysis:ghidra/benchmarks/corpus/sweep_extra.sh`.

### The Galah broker and a saturated Ollama (#3666)

Pausing Galah does not drain Ollama. Requests that Galah already forwarded sit in
Ollama's own queue, and a client that disconnects does not shorten it: in the
incident behind #3666 Ollama logged three requests as `499` after 10h42m, 10h48m
and 27m, long after Galah and the broker had logged `context canceled`. The
broker's `UPSTREAM_TIMEOUT_SECONDS` cannot help for the same reason.

Two limits keep honeypot traffic from queueing behind a benchmark:

- **Broker, `MAX_INFLIGHT` (`Xore-Inc/apiary-sensors:addons/galah/companions/galah-broker/stack.yml`; 0 disables).**
  When every slot is taken the broker answers `503` immediately and logs
  `saturated, refusing with 503`. A cancelled client releases its slot and cancels
  the upstream call. Galah turns the 503 into a `failedResponse`, which is indexed
  as an event with `honeypot.response_outcome: llm_failed`, so the refusals are
  counted, not lost.
- **Ollama, `OLLAMA_MAX_QUEUE`.** Ollama itself rejects requests beyond this queue
  depth with a 503.

Before a leg that holds the GPU, check that nothing is queued already
(`docker service logs --since 10m galah-broker_broker | grep -c saturated` and the
Ollama log), then pause `sensor-galah` and `galah-broker`. If Galah keeps running
during the leg, rely on the two limits and expect `llm_failed` events.

### Autoheal (#3578)

The label `autoheal=true` restarts nothing by itself. An autoheal container reads
it, on its own host only: the service `utilities_autoheal` on the homeserver, for
the containers that stay on Compose. A swarm task needs no label, swarm replaces
an unhealthy one. On a host without autoheal, a labelled container that turns
`unhealthy` stays that way.

Drain is the node-level alternative: `docker node update --availability drain
NODE` moves every task off a node at once, including services classified
`never`. Use it only for node maintenance ([ops/swarm runbook](../ops/swarm/README.md#runbook-node-maintenance-drain--work--active)),
never as a way to make room for a benchmark leg.
