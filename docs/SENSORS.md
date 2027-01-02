# Sensors

[← back to README](../README.md)

| Sensor | Ports | Exposed via | Notes |
|---|---|---|---|
| **cowrie** | SSH 22, Telnet 23 | raw tunnel | seeded NexusAI Ubuntu GPU node ([cowrie/README-fs.md](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/cowrie/images/cowrie/README-fs.md)) |
| **multipot** | Postgres 5432, VNC 5900, Redis 6379, ES 9200 (a decoy answering as 7.17.9 `nexusai-logging-prod`, never the real cluster: see [elasticsearch-security.md](elasticsearch-security.md)), Docker 2375, POP3 110, IMAP 143, SOCKS5 1080, HL7/MLLP 2575, ADB 5555 | raw tunnel (homeserver ports remapped, #3593; the VPS dials the host ports in vps/docker-compose.yml RULES) | light Go multi-protocol sensor — dashboard reads its events from Elasticsearch, not its log file (#403). Needs a settings file per installation and keeps files clients send: [sensor-multipot/README.md](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/multipot/README.md) |
| **dionaea** | FTP 21, TFTP 69/udp, MSRPC 135, SMB 445, MSSQL 1433, PPTP 1723, MQTT 1883, UPnP 1900/udp, MySQL 3306, SIP 5060 tcp/udp, printer 9100, Mongo 27017 | raw tunnel | broad legacy/IoT attack surface + **malware capture** |
| **conpot** | S7 102, Modbus 502, SNMP 161/udp, BACnet 47808/udp, IPMI 623/udp, ENIP 44818 | raw tunnel | **ICS/SCADA** (Siemens S7-200) |
| **conpot-s7-1200** | S7 1102, Modbus 1502 | raw tunnel | S7-1215C water-treatment persona |
| **conpot-s7-1500** | S7 2102, Modbus 2502 | raw tunnel | S7-1516 chemical-process persona |
| **conpot-iec104** | IEC-104 2404 | raw tunnel | S7-300 substation / IEC-60870-5-104 |
| **conpot-guardian** | Guardian AST 10001 | raw tunnel | fuel and tank-monitor attack surface |
| **conpot-kamstrup** | Kamstrup 1025, 50100 | raw tunnel | smart-meter data and management protocols |
| **dnp3** | DNP3 20000 | raw tunnel | ElbeGrid substation RTU -- decodes the link-layer function code plus, when the frame carries a transport+application-layer segment, the application-layer function code too (READ/WRITE/SELECT/OPERATE/DIRECT_OPERATE/etc., #610); the full frame is always captured as `frame_hex` regardless |
| **dicompot** | DICOM 11112 | raw tunnel + PROXY | vendored `nsmfoo/dicompot` medical-imaging decoy (C-ECHO/C-FIND/C-MOVE/C-GET/C-STORE) — ES-only from day one (#238, #413). #3155 sensor-fidelity audit (tier 3b) found 5 fingerprint tells; the wrapper (`Xore-Inc/apiary-sensors:addons/dicompot/images/dicompot/aetitle.go`) closes 3 of them below `RunProviderForConn` without forking upstream: the A-ASSOCIATE-AC now carries an Implementation Class UID/Version Name (tell 1), Max PDU Length in the AC is a fixed 16384 persona constant (never echoed from the SCU's proposal) instead of a hardcoded 4194304 (tell 3), and an unrecognized Called AE Title gets a real A-ASSOCIATE-RJ instead of a silent close (tell 4); a first PDU that isn't a well-formed A-ASSOCIATE-RQ now gets a real A-ABORT instead of falling through to a silent close. Tells 2 (any SOP Class UID accepted, including invalid ones) and 5 (C-FIND/C-MOVE/C-GET always return success) live inside the vendored library's own DIMSE handling, so the wrapper alone cannot reach them — #3179 therefore forks the dependency the way honeypot-cowrie patches `txtcmds`: a build-time patch program (`Xore-Inc/apiary-sensors:addons/dicompot/images/dicompot/dimse_status_patch/`) rewrites a writable copy of the pinned module inside the image build and `go mod edit -replace` points the build at that copy, leaving the committed `go.mod`/`go.sum` on the pristine pin. The A-ASSOCIATE-AC now answers result 3 (abstract syntax not supported) for a malformed or unknown Abstract Syntax UID, and a C-FIND/C-MOVE/C-GET whose query the decoy cannot serve answers 0xA702/0xA701 instead of unconditional success — while a supported SOP Class still negotiates and a valid C-FIND still returns 0x0000. Because the anchors are exact byte matches, a pin bump that moves the patched code fails the image build rather than silently shipping unpatched. That closes the remaining two, so all five #3155 tells are now closed in this decoy |
| **dns-honeypot** | DNS 53/udp | raw tunnel (homeserver port remapped to 19053, #3593; see `Xore-Inc/apiary-sensors:addons/dns-honeypot/README.md`) | from-scratch UDP reflection bait, response capped in code to at most 1.5x request size — never contacts a real resolver, so it cannot be abused as a DDoS amplification vector — ES-only from day one (#238, #415) |
| **citrix-honeypot** | raw 4443 (→ container 443) | raw tunnel + PROXY | Citrix ADC/NetScaler Gateway decoy (CVE-2019-19781 path traversal), Go port of `t3chn0m4g3/CitrixHoneypot`, own self-signed TLS — ES-only from day one (#238, #414) |
| **cisco-asa-honeypot** | WebVPN 8443, IKE 500/udp | raw tunnel + PROXY (8443) | Cisco ASA WebVPN + IKE decoy (CVE-2018-0101), Go port of `t3chn0m4g3/ciscoasa_honeypot` — the IKE side replies once per source with a real Diffie-Hellman/nonce exchange then goes silent, matching upstream's actual (not fully protocol-correct) behavior exactly — ES-only from day one (#238, #414). This is the ASA firewall persona and it stays that way: Cisco Secure FMC is a different product, and no FMC persona exists in this stack — the rules an optional one would have to follow are in [Decisions](understand/decisions.md) |
| **sonicwall-sma-honeypot** | raw 8543 (→ container 8443) | raw tunnel + PROXY | SonicWall SMA1000 Work Place/AMC decoy for the CVE-2026-83548 Work Place SSRF / CVE-2026-83549 AMC OS command injection chain — Work Place login page, `/cgi-bin/...` classified as the stage-one SSRF probe with a fixed non-attacker-steerable relay hop to `api-honeypot`'s cloud-metadata surface, synthetic AMC hop page whose own action route classifies the stage-two payload — no Suricata rule yet, no public PoC/vendor IOC gives a literal shape (#3033) |
| **rdp-honeypot** | RDP 3389 | raw tunnel + PROXY | RDP decoy, started as a Go port of `CommunityHoneyNetwork/rdphoney` — answers like a Windows server that requires Network Level Authentication, records the first CredSSP message inside TLS (`credssp` event) and ends there; reads the initial X.224 Connection Request, captures the `mstshash=` cookie username if present and the client's requested security protocols (plain RDP / TLS / CredSSP / RDSTLS / CredSSP-EarlyUserAuth) from the trailing `RDP_NEG_REQ` structure — ES-only from day one (#238, #412) |
| **http-honeypot** | `decoy.<domain>` (+ catch-all, + raw :8081 with PROXY protocol — portbridge rule carries the `pp` flag, same as citrix/cisco/rdp/dicom) | Traefik | fake nginx / login pages — unrecognized scan/rce-probe paths get a HellPot-style Markov-garbage tarpit instead of a fast reply by default (`HTTP_TARPIT=0` to disable, #246) |
| **api-honeypot** | raw 8888 | raw tunnel + PROXY | cloud metadata, Kubernetes, registry, DevOps and LLM API probes — same binary as http-honeypot, same tarpit behavior |
| **snare + tanner** | `www-portal.<domain>` | Traefik | fictional Meridian portal → payload analysis |
| **endlessh** | SSH 19024 (own port, not cowrie's) | raw tunnel + PROXY, public **2022** (#1509 -- not 2222, which is this VPS's own real sshd, confirmed live before picking a port) | SSH pre-auth tarpit, Go port of `skeeto/endlessh`'s core trick — sends random non-"SSH-" banner lines forever, real handshake never begins. Own port deliberately, not cowrie's: diverting an attacker here instead of cowrie's real fake-shell capture would trade depth for a cheap time-waste (#246) |
| **beelzebub** | SSH 2200 (2nd, LLM-capable listener, static-only here), LDAP 389, MCP 8000, HTTP 8880 | raw tunnel (homeserver ports remapped, #3593; see `Xore-Inc/apiary-sensors:addons/beelzebub/README.md`) | vendored `beelzebub-labs/beelzebub` deception runtime (#1418) -- LDAP/MCP fill real protocol gaps, SSH is a second differently-fingerprinted listener alongside Cowrie, HTTP is a WordPress decoy; no Ollama wiring (would cross the `honeypot-llm` network's sensors-never-reach-the-model boundary, see `Xore-Inc/apiary-sensors:addons/beelzebub/README.md`) and no Traefik hostname (beelzebub can't parse PROXY protocol or read X-Forwarded-For, so a hostname-fronted copy would have an unattributable source IP) -- ES-only from day one |
| **hellpot** | HTTP 8080 | raw tunnel + Traefik (`www`/bare-domain/`static`, #1509 -- deliberately routed here, replacing a long-dead `socat-static` bridge; no *dedicated* honeypot hostname, this piggybacks the top-level domain's catch-all instead) | vendored `yunginnanet/HellPot` bot tarpit (#1419) -- streams endless Markov-chain garbage to any request, punishing scanners/scrapers rather than just logging them; upstream's own X-Real-IP trust is unconditional and client-spoofable -- confirmed live -- so `hellpot/router_patch.py` removes it and this stack resolves the real IP via `ip-enrichment-worker`'s via_port join instead (raw-tunnel path) or Traefik's XFF (Traefik-routed path), same as beelzebub/http-honeypot -- ES-only from day one |
| **elasticpot** | HTTP 9201 (own port -- multipot's own hand-rolled Elasticsearch decoy already owns 9200, see `Xore-Inc/apiary-sensors:addons/elasticpot/README.md`) | raw tunnel | vendored `gitlab.com/bontchev/elasticpot` (#1423), a second, deliberately distinct Elasticsearch decoy (own persona/asset_id, own container name, own port -- see `Xore-Inc/apiary-sensors:addons/elasticpot/README.md`'s naming-care note; multipot's pre-existing 9200 decoy is itself self-written, flagged as a separate follow-up decision rather than replaced here); patched (`elasticpot/no_egress_patch.py`) to stop an unconditional startup call to `https://ident.me` that crashed the process outright when outbound internet wasn't reachable -- ES-only from day one |
| **galah** | HTTP 8888 (home), public 8889, plus Traefik `hub.<domain>` (#1511 -- galah's raw port isn't on Cloudflare's proxied non-standard-port allowlist, confirmed live unreachable through the domain otherwise) | raw tunnel + Traefik | vendored `0x4d31/galah` LLM-powered HTTP honeypot (#1420) -- generates a realistic fake response to any request via the shared Ollama instance, reached only through `galah-llm-broker`, a small purpose-built reverse proxy that's the sole bridge onto `honeypot-llm` for this sensor (galah's own container never joins that network, same invariant beelzebub's static-only choice preserved); model `qwen2.5:7b-instruct-q4_K_M`, not any already-pulled Qwen3/3.5 model -- galah's vendored LLM client has no way to send Ollama's `think: false` field, and a live test showed Qwen3.5's thinking mode running for 90s+ without stopping. `timeout_patch.py` raises galah's own hardcoded 10s response deadline to 100s and `galah-llm-broker`'s `UPSTREAM_TIMEOUT_SECONDS` to 90 (#1513) -- a cold-loaded model (Ollama's default 5-minute idle unload, the normal case for a honeypot) measured 15.1s of load_duration alone in one live sample and over 40s in a second sample under real GPU contention, comfortably past the original 8-10s ceiling and the actual cause of every real hit returning HTTP 500 instead of a decoy response; the new timeouts are set with real margin past either observed sample, not just the first. `xff_trust_patch.py` (#1511) trusts `X-Forwarded-For` from the WireGuard tunnel peer only, needed now that galah is reachable both raw-port (via_port resolution, unchanged) and Traefik-routed (XFF resolution, new) -- ES-only from day one |
| **sentrypeer** | SIP 5070 (public), 5060 internally -- a port shift, not a collision: dionaea already binds host 5060 for its own generic SIP banner-grab, sentrypeer's own listener is hardcoded to 5060 internally with no config option | raw tunnel | vendored `SentryPeer/SentryPeer` SIP/VoIP fraud-detection honeypot (#1424) -- real SIP protocol parsing (osip2), not a banner-grab; `sentrypeer/nul_byte_crash_patch.py` fixes a real, confirmed-live crash where any packet with an embedded NUL byte panicked the SIP listener thread; peer-to-peer bad-actor sharing and its RESTful API both left disabled (same no-third-party-sharing call as `docs/community-threat-intel-sharing.md`); no Traefik hostname (SIP has no HTTP-style header a proxy could set) -- ES-only from day one |
| **mailoney** | SMTP 25 | raw tunnel | vendored `awhitehatter/mailoney` (#1422), takes over port 25 from multipot's own retired self-written SMTP handler -- real DATA/message-body capture (multipot's handler never had this), EHLO, AUTH PLAIN and AUTH LOGIN credential capture; a keyed hash private to the installation decides which logins work (`MAILONEY_ACCEPT_ONE_IN`, default 8, 0 refuses all), so the same login always gets the same answer. Upstream persists sessions to a SQLAlchemy DB only, no JSON log of its own; `mailoney/json_log_patch.py` adds a flat per-event JSON-line sink matching this stack's convention, and fixes a real found-live bug along the way -- upstream lowercases the whole request line (including the AUTH PLAIN base64 payload) before decoding it, silently corrupting any captured credential with an uppercase letter -- ES-only from day one. Lines that are no SMTP command are logged as `unknown-command` events (#3489; at most 20 per session, 512 characters each, `after_message` says whether a message came first); a password in such a line goes into `password`, as from AUTH, and the answer to the client is unchanged |
| **canarytokens** | management UI/API 19426 (WireGuard-tunnel only); HTTP-channel 19427 also public via VPS Traefik `HostRegexp(\`^[a-z0-9]{25}\.honeypot\.example$\`)` (a wildcard on the bare apex, not a fixed Host(); exactly one 25-character token label, so a guessed name like `pangolin.` stays with the honeypot-web decoy, #4968) -> `socat-hp-canarytokens` (#1487); DNS channel 19354/udp, reached only from the VPS's IPv6 53/udp bridge `socat-hp-canarytokens-dns` for the delegated DNS-token zone (#4779) | internal, `canarytokens-adapter`'s own webhook | self-hosted `thinkst/canarytokens` (#1426), a different deception *category* -- planted honeytokens (documents, URLs, DNS names, credentials) that alert the instant something touches them, not a listening decoy protocol. Token creation IS scriptable despite the #1415 research pass's premise: a real `POST` endpoint exists at a deliberately non-guessable path (`frontend/app.py`'s `ROOT_API_ENDPOINT`, an anti-scraping measure -- not `/api/generate`, confirmed live by actually calling it, not by reading the OpenAPI schema alone). #1487 uses it: the dashboard's Settings > Canarytokens pane creates PDF/Word/Excel/custom-image/Windows-Folder/QR tokens on demand for external use (planted anywhere outside this honeypot, not just its own personas), and the operator downloads the resulting artifact. `canarydrop.generate_random_hostname()` prepends each token's own random value as a subdomain of `CANARY_PUBLIC_HOSTNAME` -- the wildcard match (not a dedicated `cdn`/`canary`/`token*` subdomain) is what a wildcard-cert-covered domain and an actual, previously-unknown-at-DNS-time random label both require; see `docs/CGNAT-DEPLOYMENT.md`'s DNS section. `#1427`'s cross-honeypot breadcrumbs (baked into persona files at deploy time) remain a separate, still-internal-only use of the same platform. Which token types have actually been observed firing end to end -- and how to repeat the observation -- is tracked manually in [`docs/canarytoken-live-fire-checklist.md`](canarytoken-live-fire-checklist.md) (#2848). |
| **suricata** | (sniffs all traffic, runs on the **VPS**) | — | IDS over every honeypot packet → eve.json → ELK, pcap → Arkime |

multipot cedes FTP/MySQL/MSSQL/Mongo to Dionaea, and SMTP to mailoney, automatically
(`MULTIPOT_DISABLE`), so ports never clash.

Dionaea enables `log_json`, `log_incident`, and `store` at startup. Connection
summaries go to `logs/dionaea/dionaea.json`, complete incident records go to
`logs/dionaea/dionaea_incident.json`, and captured payloads are stored by hash
in the persistent `dionaea-lib` volume for the dashboard's `/payloads` page.

The dionaea image carries a rebuilt `libemu` (#4013). Every inbound stream, TCP and UDP, goes
through dionaea's `filter_emu`, and the packaged libemu divided by zero (SIGFPE, task exit 136)
on a chunk of a single `0xe8` byte: its hash table gets `size / 2` buckets, which is 0. The same
library also crashed on a guest `idiv` of INT_MIN by -1. `dionaea/libemu_patch.py` clamps the table
to one bucket and fails the emulated instruction instead; the Dockerfile builds libemu from the
package source the base image installed, replays `dionaea/tests/libemu_sigfpe_repro.c` against the
packaged library (it must crash) and the rebuilt one (it must not), and fails the build otherwise.
Check a deployed sensor with a one-byte `\xe8` sent to its FTP port: the task keeps running.
Cowrie's hash-addressed upload/download directory is persisted under
`logs/cowrie/downloads`, so script payloads (shell, PowerShell, VBS, Python,
JavaScript, PHP, Perl, and arbitrary binaries) survive container recreation.
Inline script commands are additionally retained as inert SHA-256 artifacts in
the dashboard state volume. The dashboard `/payloads` page inventories all
three stores recursively, identifies each contributing source, and offers
per-source filters while deduplicating identical hash-addressed artifacts.
Captured content is never executed.
The `payload-dedupe` service scans these stores hourly and atomically replaces
same-filesystem duplicates with hard links. Existing event/download URLs remain
valid while duplicate disk blocks are reclaimed; its last-run report is stored
at `state/dedupe/payload-dedupe.json`.
Neither service produces per-event chatter: `payload-dedupe` prints a single
JSON result line per pass, and `log-maintenance` writes one stderr line per
rotation. The `log-maintenance` sidecar copy-truncates and gzips
human-readable Dionaea, Conpot, and Cowrie logs at 256 MiB (four archives).
Structured JSON event streams are deliberately never rotated by that sidecar,
which preserves Filebeat offsets and dashboard ingestion.
Because RFC 1350 TFTP switches to a dynamic transfer-ID port, the internal
`tftp-relay` keeps public UDP 69 stable while forwarding that exchange to
Dionaea inside `honeynet`; it is infrastructure and is not shown as a sensor.

### RDP: claimed names are not logins

`rdp-honeypot` ends before a login, so the name in an RDP cookie comes
before any password or authentication. Since 2026-12-22 (#5051) these connections are
counted as **claimed names**: a tile of their own on the overview and a line of their
own in reports. They are no longer part of any login count and no longer carry the
ATT&CK technique T1110 (brute force).

The change also covers the past: the login counts are read from the stored events or
from hourly sums that were computed again, and the T1110 tag was removed from the
stored RDP events. A login total noted down before that day can therefore be higher
than the one shown now. Reports made earlier keep their numbers.

## Every sensor field in the dashboard (#4373)

Every field a sensor or enricher writes is shown on the dashboard's event page
(Overview, "Every field") and per record on the session's Raw tab: grouped,
labelled in plain words with the raw field name under each value, and decoded
where the dashboard has a decoder (Modbus, DNP3, S7comm, COTP, IEC 104, BACnet,
EtherNet/IP, Zeek conn, DNS, HTTP/SIP, TLS, JA4+, HASSH, p0f, Suricata, Cowrie,
Conpot, reputation, ATT&CK/CVE). A field without a decoder still gets a row.

The dashboard's guard test reads a value-free copy of the live field list
(`src/data/__fixtures__/field-inventory.json` in apiary-dashboard). After a
sensor change that adds fields, refresh it on the homeserver (read-only):

```sh
python3 scripts/es-field-inventory.py --out /tmp/inv.json --fixture /tmp/fields.json
```

then copy the event families of `fields.json` into the dashboard fixture.
`inv.json` also carries fill rates and the fields that are mapped but carry no
data.

## Evidence that is not a sensor

One source is deliberately **not** in the table above, because it is not a
decoy and does not pretend to be one: an **authorized Cisco Secure FMC
management-audit export**. A sensor record says an attacker aimed something
here; a management-audit record says an operator changed something there, and
the two must never be read as the same kind of claim. The normalized shape such
an export would be reduced to — and the invariants that keep a request-shaped
record from ever becoming a completed-change event — are specified in
[FMC-MANAGEMENT-AUDIT-CONTRACT.md](FMC-MANAGEMENT-AUDIT-CONTRACT.md) (#3215).
That is a **contract only**: no normalizer, no connector, no live audit reader,
no index, no new sensor, no compose entry and no decoy exist or are authorized
by it, and #3215 stays blocked until an authorized audit source does. Cisco
Secure FMC is also a different product from this table's `cisco-asa-honeypot`
persona and never borrows its identity.

Filebeat writes sensor events to versioned `honeypot-v2-*` data streams. The
`elasticsearch-setup` one-shot maps each original `honeypot` object as
`flattened`, so heterogeneous Dionaea/Conpot/Cowrie fields cannot reject one
another due to type conflicts. Non-indexable events also fall back to
`dead-letter-honeypot` instead of being silently discarded.
GeoIP enrichment is best-effort: empty or malformed addresses are skipped, but
the original event is always retained.
ILM keeps raw Suricata indices and honeypot data streams for
`HONEYPOT_RETENTION_DAYS` (30 at the *code* fallback), and dead-letter records
for twice that, so high-volume scans cannot fill the disk. Every window derives
from that one knob, and the shipped configuration does **not** use the
fallback: the tracked `.env.example` files of the Elasticsearch stacks set
`HONEYPOT_RETENTION_DAYS=21` (#2820), at which the three windows above become
**21d / 21d / 42d** (dead-letter is `retention*2`). Suricata used to be
`retention*7/30`, 4 days at 21, which deleted every Suricata day 17 days before
the honeypot events of the same attack (#4321); since then it keeps the full
window. Only the ILM *policy names* (`suricata-7d`, `honeypot-30d`,
`dead-letter-60d`) stay fixed; they are identifiers referenced by the index
templates, not claims about duration, and `suricata-7d` in particular is
named for the old 7-day default.

A Suricata event (alert, packet, flow) therefore stays as long as the honeypot
events of the same attack, 21 days. Suricata is the largest term in the shard
budget (one daily index per event type, `tests/docs/test_3283_shard_budget.py`
projects about 660 primary shards at 21 against the 750 budget), so a deployment
that raises the knob to 30 must first coarsen the Suricata rollover. The doc-count
watch (docs/CI-CD.md) counts an on-schedule delete as retention, not as a loss.
The daily SLM snapshots (`honeypot-daily-*`, 14 days) still hold the deleted days.

## Runtime resource budgets

Every service has a CPU, memory, and Docker `json-file` log budget. The
limits are intentionally generous relative to the host (16 logical CPUs and
91 GiB RAM): Elasticsearch gets 12 GiB with a 6 GiB heap; Arkime capture 6 GiB;
Kibana, Filebeat, and the TANNER analyzer receive 2 GiB; EveBox, Dionaea, Arkime
viewer, and the live dashboard receive 1 GiB (the dashboard also has two CPUs). The
remaining lightweight sensors receive 128-512 MiB. Docker console logs rotate
at 25 MiB with three files, independently from sensor event files under
`./logs`.

## HTTPS investigation UIs (each its own subdomain, all Keycloak-gated)

| Dashboard | Subdomain | Container |
|---|---|---|
| Live sensor view (ours) | `honeypot.<domain>` | apiary-dashboard :3000 |
| Kibana (ELK + Suricata) | `kibana.<domain>` | `kibana` :5601 |
| TANNER web-attack analysis | `tanner.<domain>` | `tanner_web` :8091 |
| EveBox (Suricata events) | `evebox.<domain>` | `evebox` :5636 |
| Arkime (packet sessions) | `arkime.<domain>` | `arkime-viewer` :8005 |

Each is bridged to the VPS by its own `socat-hp-*` service (one socat per
service, the reliable/consistent way) and routed by
[Traefik](../vps/traefik/) through a per-service `oauth2-proxy` gateway
(ForwardAuth middleware), all backed by the same Keycloak realm running at
home (`swarm/stacks/keycloak`). There is no
separate "auth portal" stack or container to deploy anymore — that was the
retired `Xore-Inc/auth-backend` runtime (hard cutover, see
[KEYCLOAK-CUTOVER.md](KEYCLOAK-CUTOVER.md)); `Xore-Inc/auth-backend` now only
supplies the Keycloak login/account/email theme
(`Xore-Inc/auth-backend`'s `themes/apiary`), not a running service. To stand
this up: deploy the Keycloak stack (`swarm/stacks/keycloak`,
see [KEYCLOAK-OPERATIONS.md](KEYCLOAK-OPERATIONS.md)), configure each
investigation UI's `oauth2-proxy` client in `vps/docker-compose.yml`, then
point proxied Cloudflare records at the VPS for each subdomain.

## SNARE + TANNER

SNARE serves the repository-owned fictional Meridian customer portal and feeds every request to
TANNER, which emulates the vulnerabilities attackers probe for (SQLi, LFI/RFI,
XSS, command execution, PHP code/object injection, XXE, CRLF and template
injection) and stores sessions in Redis. TANNER's emulation containers are
isolated from the homeserver Docker socket and are not a malware detonation
environment. Suspicious payload detonation belongs in the separate KVM/libvirt
sandbox described in [`sandbox/README.md`](https://github.com/Xore-Inc/apiary-sandbox/blob/main/docs/sandbox/README.md). The containers the emulators
start run in a small VM ([`ops/emulator-vm`](../ops/emulator-vm/README.md)). Containers: `tanner_redis`, `tanner_phpox`, `tanner_api`,
`tanner` (analyzer, `:8090`), `tanner_web` (dashboard, `:8091`), `snare` (`:8080`) --
six services on `tanner_local`, except `tanner_phpox`.

`tanner_phpox` (#4629) evaluates the PHP that the php_code_injection,
php_object_injection and rfi emulators hand it and returns the output, which tanner
answers the attacker with and logs in `response_msg.response.message.detection.payload`.
It serves our own `server.php` (`tanner/phpox/`), not upstream phpox: upstream's entry point
needs the PHP 5 era BFR extension and never ran on PHP 8. Each evaluation is a separate
`php -n` child in its own tmpfs directory (open_basedir), with process, network, mail and
ini functions disabled and command/host functions answered by persona stubs
(`prepend.php`: `id`, `uname -a`, `/etc/passwd` and so on as the Meridian portal would
answer), 32 MB, 3 s CPU and wall clock, 64 KB of output. The container sits only on
`phpox_net` (internal, shared with `tanner` alone), so nothing it evaluates has a route
out; it has no capabilities, a read-only root and a pids limit.

The persona clone itself is not one of them:
`snare-clone` is a one-shot job in `honeypot-init` (`hp-snare-clone`) that writes the
`snare-pages` volume `snare` reads. The page source lives under
[snare/persona](https://github.com/Xore-Inc/apiary-sensors/tree/main/addons/snare/images/snare/persona)
and is transformed into SNARE's content-addressed store during the image build;
no third-party site is cloned. The job takes the portal's public host name from
`SNARE_PUBLIC_HOST` in that stack's `.env`; without it the portal serves
nothing under `/.well-known/`. All `mushorg/*` images are third-party
— verify tags/args upstream (needs a live build/pull).

TANNER's data files (the dork list, the crawler user-agent list, the SQLite emulator's
`db_config.json`, the GeoLite2 City database, the template-injection helpers) are copied by
the Dockerfile into `/opt/tanner/data` (#4278): upstream's `setup.py` names absolute targets,
which a wheel install puts under `site-packages/opt/tanner/...`, so the paths in
`config.yaml` did not exist. `/opt/tanner/db` is the SQLite emulator's working directory
(the emulated database plus one copy per attacker session) and is a 64 MiB tmpfs on the
`tanner` service only. To check it from outside, send a UNION query through the public
portal, e.g. `/index.html?id=1' UNION SELECT 1,username,password,email FROM users--`, and look
for an `sqli` detection in `tanner_report.json`; the `/dorks` endpoint of `tanner:8090`
returns the dork list.

## Suricata — analysing all the traffic

`suricata` runs **on the VPS** (host networking, sniffing the public interface
`CAPTURE_INTERFACE`, written at boot by `detect-capture-interface.service`,
falling back to the legacy `SURICATA_IFACE` and then to `eth0` — *not* the old
`ens6`, which a reboot has already renamed) so it sees real attacker source IPs
before the tunnel. It writes to `/opt/stacks/apiary/logs/suricata/` on the VPS:

- `eve.json` (alerts, http, dns, tls, flow) — Filebeat on the home server ships
  it to the `suricata-*` Elasticsearch index (stats events are dropped, see
  [analysis/filebeat.yml](../arcane/home/honeypot-elk/analysis/filebeat.yml)).
- `pcap/log.pcap.<epoch>` — full packet capture, rotated at **4mb**
  (Suricata's hard minimum; smaller values crash pcap-log) with
  `max-files: 12500` ≈ 50 GB retention. Consumed by Arkime, see below.

**BPF filter (important):** the af-packet section of
[`vps/suricata/suricata.yaml`](../vps/suricata/suricata.yaml) sets
`bpf-filter: "not udp port 51820 and not port 514 and …"`. The second half keeps the text of
syslog messages out of the captures; Zeek still records the connections. Port 11211 stays in
the captures, but what Suricata takes for a URL or a file name there is dropped before its
records are stored (`geoip-honeypot` in `elasticsearch-setup.sh`). The first half
excludes the WireGuard tunnel. Without it
Suricata captures its own log-shipping traffic (sshfs reads of pcap/eve.json
ride the tunnel on the same interface) — a feedback loop that inflates
pcap-log to 100 MB every few seconds. A positional BPF arg on the suricata
command line is silently ignored; it must live in the yaml.

The home server mounts the VPS log dir read-only via sshfs/fstab. Use
`setup-home-network.sh` to select the required uplink and
`setup-suricata-logs-home.sh` to install WireGuard-aware mount ordering and
retries. Rule updates: `suricata-update` runs as a one-shot container before
each suricata start.

## Arkime — full packet capture search

Arkime capture **cannot watch the sshfs mount directly**: its `--monitor` uses
kernel inotify, and inotify never fires for writes done on another machine.
The `pcap-sync` sidecar bridges that: every 30 s it copies **closed** pcap
files from the sshfs mount to the local `logs/arkime-raw/`, where inotify works
and `arkime-capture -R file:///opt/arkime/raw --monitor --skip` imports each
file seconds after it lands. The copier is
`swarm/stacks/elk/configs/pcap-sync.sh`.

- **A recording** is a file whose name matches
  `swarm/stacks/elk/configs/pcap-recording.ere` (`log.pcap.<seconds>`,
  optionally `.<microseconds>`). The copier, its healthcheck, the watchdog and
  the flow watch all read that one rule; other files are not counted.
- **Closed** means a recording with a later time in its name exists and size and
  time stamp were the same on the pass before. A recording therefore arrives one
  pass (30 s) later than it could.
- **Whole or not at all:** the copy is written as `.part.<time>`, its size is
  compared with the source, then it is renamed. A copy that breaks off leaves no
  file under the recording's name and is done again on the next pass. Files
  that were left short before this are not fetched again.
- **Telling Arkime:** its monitor reacts to `IN_CLOSE_WRITE` only (checked on
  v6.9.3: a rename or hard link into the folder is not noticed until capture
  restarts). So after the rename the copier opens the final name for appending
  and closes it without writing. A `.pending.<time>` marker covers a stop in
  between; a second such close of the unchanged file did not import it again. Neither helper name may contain
  `log.pcap.`, which Arkime would import.

pcap-sync runs as the swarm service `elk_pcap-sync` (#4806); Swarm replaces a
stopped or unhealthy task. `apiary-pcap-sync-watchdog.timer`
(`scripts/install-pcap-sync-watchdog.sh`, #4353) forces a new task when the
VPS side has fresh pcaps but arkime-raw has had nothing for 30 minutes. It
never touches the Compose copy `hp-pcap-sync` while the service exists: two
copiers make Arkime import every pcap twice, because each `cp` fires
`IN_CLOSE_WRITE` again (#4918, 124 pcaps on 2026-12-20). Only without the
service (before the cutover, or after a rollback to Compose) does it start a
stopped `hp-pcap-sync` once the sshfs source answers, as it did after the
2026-12-04 VPS outage that left the container down for two hours. `scripts/pcap-flow-watch.py`
(hourly, `feed-freshness-watch.yml`) opens a `pcap-flow-alarm` issue when no
recording reached arkime-raw for an hour, or when one of the two folders cannot
be read.

End-to-end latency is one Suricata rotation (~1–5 min depending on traffic)
plus a few seconds. A pcap file only becomes visible to Arkime once Suricata
*closes* it — there is no time-based rotation in Suricata 7, so quiet periods
mean longer latency. Local copies are pruned after 50 days (~50 GB, matching
the VPS ring); the viewer serves packet payloads from these files.

Web UI: `http://<HP_BIND>:19080` (`arkime.<domain>` via Traefik).

> **Source IPs & the tunnel.** socat/portbridge terminate the attacker's TCP
> connection on the VPS and re-dial over WireGuard, so without help the sensors
> would see the **VPS WireGuard IP** (`10.8.0.1`) as the source. This stack
> recovers the real attacker IP three ways:
>
> - **PROXY protocol.** portbridge rules tagged `:pp` prepend a HAProxy PROXY v1
>   header carrying the real client address. **multipot** and the
>   **http/api-honeypots** (`PROXY_PROTOCOL=1`), **dnp3** (`PROXY_PROTOCOL=1`),
>   **dicompot** (`PROXY_PROTOCOL=1`), **citrix-honeypot**,
>   **sonicwall-sma-honeypot** (`PROXY_PROTOCOL=1`),
>   **cisco-asa-honeypot**'s WebVPN side and **rdp-honeypot** (`PROXY_PROTOCOL=1`),
>   **endlessh** (`PROXY_PROTOCOL=1`, public 2022) and **all conpot sensors**
>   (`CONPOT_PROXY_PROTOCOL=1`, gevent shim baked in
>   by `conpot/proxy_patch.py`) parse it, so those events log the true IP and
>   port. The http listener sniffs the header, so Traefik-routed requests (no
>   header) keep working too.
> - **X-Forwarded-For.** Traefik-routed **HTTP** requests arrive from the tunnel
>   peer with Traefik's XFF; the http-honeypot trusts XFF only from that peer.
> - **portbridge connection log.** For sensors that can't parse PROXY
>   (**cowrie** — Twisted's `haproxy:` endpoint parses but does not apply the
>   address — and **dionaea**), and for **every UDP port**, where PROXY protocol
>   has no meaning at all, portbridge's `CONN_LOG` records the real IP per
>   connection along with the upstream source port it will arrive on; ship that
>   dir to the home stack (same mount pattern as Suricata, but **without
>   `x-systemd.automount`** — autofs triggers return EPERM to container
>   processes) and the enrichment worker joins it by source port and
>   connection start time at ingest. The mount must not use
>   `default_permissions`, or the worker (uid 65534) cannot read the log and
>   attribution silently stops (#3573). Join rule, outcomes and the history
>   backfill: [TUNNEL-ATTRIBUTION.md](TUNNEL-ATTRIBUTION.md).
>
> Suricata already sees real IPs (it sniffs the public interface on the VPS).
> Net result: the live dashboard can pivot on a single attacker IP across every
> sensor. Running the whole stack **on the VPS** (`HP_BIND=0.0.0.0`, skip the
> tunnel) remains an option if you'd rather avoid PROXY protocol entirely.
