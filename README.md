<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="branding/assets/logo/apiary-lockup-for-dark.png">
    <source media="(prefers-color-scheme: light)" srcset="branding/assets/logo/apiary-lockup-for-light.png">
    <img src="branding/assets/logo/apiary-lockup-for-light.png" alt="APIARY — Automated Payload Intelligence &amp; Attacker Response" width="900">
  </picture>
</p>

# A multi-service honeypot and automated malware-analysis stack

A full honeypot deployment that follows this repo's CGNAT pattern: the sensors
run at **home under Arcane**, publish only on the WireGuard interface, and are
exposed to the internet **through the VPS** — HTTP via Traefik, everything else
raw-tunnelled with a port bridge.

The "automated" half is done by named loops, not asserted. It **correlates**
attacker activity across sensors and rolls it up into identities and campaigns
(`WORKER_LOOPS=correlator` and `attacker-identity`,
[backend-service/src/worker.rs](https://github.com/Xore-Inc/apiary-backend/blob/main/backend-service/src/worker.rs));
**detects** anomalies by scoring every event with an IsolationForest/HBOS/LSTM
composite ([ml-worker/worker.py](ml-worker/worker.py)); **dedupes and
YARA-scans** captured payloads
([swarm/stacks/payload-analysis](swarm/stacks/payload-analysis/README.md));
**raises** alerts on a 60s loop with cooldown and an optional webhook, and
**schedules** generated reports (the `alert-notifier` and `reports-scheduler`
loops, same `worker.rs`); and **reports** attacker IPs to AbuseIPDB and
Blocklist.de, dry-run by default
([arcane/home/honeypot-utilities/reporter/](arcane/home/honeypot-utilities/reporter/),
see [docs/ip-reporting-plan.md](docs/ip-reporting-plan.md)). The full sweep
behind that sentence is
in [#3504](https://github.com/Xore-Inc/APIARY/issues/3504).

This is a public repository: copy the example environment files locally and
never commit real addresses, credentials, captures, payloads, or sandbox images.

```mermaid
flowchart LR
  attacker["attacker"] -->|"HTTP/HTTPS"| traefik["Traefik<br/>TLS, auth"]
  attacker -->|"raw TCP/UDP"| portbridge["portbridge"]
  traefik --> wg["WireGuard tunnel"]
  portbridge --> wg
  wg --> home["home APIARY stacks<br/>@ 10.8.0.2"]
```

Everything runs as Docker Swarm stacks from [`swarm/stacks/`](swarm/stacks/), deployed through
Arcane, except what Swarm can't express: the control plane itself, the one-time setup jobs, the
sandbox's per-run containers and one privileged daemon (see
[docs/ARCANE-GIT-SYNC.md](docs/ARCANE-GIT-SYNC.md) for how a commit reaches the live host, and
[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for how the pieces fit):

| Piece | Runs on | Maturity | What |
|---|---|---|---|
| [`keycloak`](swarm/stacks/keycloak/README.md) | **home** | supported | Keycloak and PostgreSQL; only Keycloak is reachable from the VPS's Traefik over WireGuard |
| `sensor-*`, one stack per decoy, except `sensor-galah` | **home** | supported | the sensors; what each one emulates is in [docs/SENSORS.md](docs/SENSORS.md) |
| [`sensor-galah`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/galah/README.md), [`galah-broker`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/galah/companions/galah-broker/README.md) | **home** | experimental | an LLM-driven decoy: its answers come from a model through the broker, so the output is unverified (the broker is its guard) |
| [`sensor-sonicwall-sma`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/sonicwall-sma-honeypot/README.md) | **home** | supported | a decoy like the other sensors, enabled in its addon and in the full profile ([`deploy-profiles/full.txt`](deploy-profiles/full.txt)) |
| [`canarytokens`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/canarytokens/README.md) | **home** | supported | self-hosted honeytoken platform (#1426): planted artifacts rather than a listening decoy. The dashboard's Settings > Canarytokens pane creates tokens for use *outside* this honeypot |
| [`tanner`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/tanner/README.md) | **home** | supported | the TANNER emulators behind the SNARE decoy; the containers they start run in a small VM ([`ops/emulator-vm`](ops/emulator-vm/README.md)) |
| [`elasticsearch`](swarm/stacks/elasticsearch/README.md), [`kibana`](swarm/stacks/kibana/README.md), [`elk`](swarm/stacks/elk/README.md) | **home** | supported | storage, search, Filebeat, EveBox and Arkime |
| [`backend-api`](https://github.com/Xore-Inc/apiary-backend/blob/main/stacks/backend-api/README.md), [`backend-workers`](https://github.com/Xore-Inc/apiary-backend/blob/main/stacks/backend-workers/README.md) | **home** | supported | the Rust backend: the read and write APIs, and the loops that attribute, correlate, enrich and import |
| [`dashboard`](swarm/stacks/dashboard/README.md) | **home** | supported | the web interface, [Xore-Inc/apiary-dashboard](https://github.com/Xore-Inc/apiary-dashboard) |
| [`ml-worker`](swarm/stacks/ml-worker/README.md), [`llm-worker`](swarm/stacks/llm-worker/README.md), [`llm`](swarm/stacks/llm/README.md) | **home** | experimental | anomaly scoring and local model triage |
| [`ghidra`](swarm/stacks/ghidra/README.md) | **home** | experimental | static analysis |
| `revdeck` (a service of [`ghidra`](swarm/stacks/ghidra/README.md)) | **home** | experimental | the Rev·Deck front end, built with APIARY's ProxyFix shim ([`ghidra` stack](swarm/stacks/ghidra/stack.yml)) |
| [`auth-events-worker`](swarm/stacks/auth-events-worker/README.md) | **home** | supported | the authentication event worker, a stack of its own on the deploy path |
| `attacker-identity`, `correlator`, `payload-inventory` | **home** | supported | roles of the [`backend-workers`](https://github.com/Xore-Inc/apiary-backend/blob/main/stacks/backend-workers/README.md) stack (`WORKER_LOOPS`), where the backend image runs them |
| `vault-worker` | **home** | research-only | built by [apiary-analysis](https://github.com/Xore-Inc/apiary-analysis), but no stack or deploy profile runs it |
| `legacy` Compose services in [`honeypot-dionaea`](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/dionaea/stack.yml) and [`honeypot-init`](arcane/home/honeypot-init/compose.yml) | **home** | rollback-only | kept under `profiles: [legacy]` as the rollback copy; not started |
| [`payload-analysis`](swarm/stacks/payload-analysis/README.md) | **home** | supported | payload dedup and YARA scanning |
| [`utilities`](swarm/stacks/utilities/README.md), [`init`](swarm/stacks/init/README.md) | **home** | supported | log rotation, disk monitoring and reporting; GeoIP and threat-list updates |
| [`honeypot-init`](arcane/home/honeypot-init/compose.yml) (Compose) | **home** | supported | one-time setup jobs: log paths, Elasticsearch templates, Arkime schema, persona validation |
| `vps-*`, `edge-*` | **VPS** | supported | Traefik, portbridge's raw tunnels, Suricata, the bridges to the homeserver and the login gateways |
| `rex86-eval`, `llm-bench` | **home** | research-only | benchmarking and interactive reverse-engineering tools, run by hand |

Maturity says what a piece is meant for, not whether it is healthy right now; see [docs/MATURITY.md](docs/MATURITY.md).

Every stack above is an Arcane Git sync. The Compose projects that stay are listed in
[`arcane/manifests/home-production.json`](arcane/manifests/home-production.json)
-- see [docs/ARCANE-GIT-SYNC.md](docs/ARCANE-GIT-SYNC.md) for the sync
model, cutover procedure, and confirmed platform limitations.
`honeypot-arcane` itself (the manager these syncs run inside) stays
installer/`deploy.yml`-managed rather than becoming a self-referential sync
-- syncing the thing that has to already be running before any sync can
happen would be a bootstrap loop.

Six more home-hosted stacks are Arcane-managed the same way but keep their
existing repository-root path instead of moving under `arcane/home/`, since
they were already self-contained and are cross-referenced by CI/the
installer at those paths:
[`auth-events-worker/`](auth-events-worker/),
[`llm-worker/`](llm-worker/), [`ml-worker/`](ml-worker/),
[`analysis/ghidra/`](analysis/ghidra/), [`sandbox/ghosts/`](sandbox/ghosts/),
[`technitium/`](technitium/).

The root [`docker-compose.yml`](docker-compose.yml) is an empty marker kept
only so `docker compose config` has something to validate against in this
directory — it is not itself an Arcane-managed stack and isn't counted
above. [`docker-compose.sandbox.yml`](docker-compose.sandbox.yml) is a
per-detonation Windows gateway/capture Compose file the sandbox brings up
and tears down around a single run; it's likewise not a standing stack.
ML, LLM, the Windows sandbox, and CAPE run their own independently managed
services outside this count — see [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
for where those fit.

## Public repositories

The platform is split over public repositories in the Xore-Inc organization.

| Repository | What it holds |
|---|---|
| [APIARY](https://github.com/Xore-Inc/APIARY) | This repository: the platform, its documentation, the shared stacks and settings |
| [apiary-sensors](https://github.com/Xore-Inc/apiary-sensors) | Honeypot sensors of the APIARY platform, one folder per add-on |
| [apiary-analysis](https://github.com/Xore-Inc/apiary-analysis) | Malware and session analysis of the APIARY platform: Ghidra, YARA, LLM and ML workers |
| [apiary-sandbox](https://github.com/Xore-Inc/apiary-sandbox) | Isolated malware sandboxes of the APIARY platform: Linux, Windows, CAPE and GHOSTS |
| [apiary-backend](https://github.com/Xore-Inc/apiary-backend) | Backend API and workers of the APIARY platform |
| [apiary-build](https://github.com/Xore-Inc/apiary-build) | Base images and shared CI for the APIARY repositories |
| [apiary-dashboard](https://github.com/Xore-Inc/apiary-dashboard) | The web dashboard of the APIARY platform (TanStack Start, Bun and Astryx) |
| [auth-backend](https://github.com/Xore-Inc/auth-backend) | Presentation-only Keycloak theme for the sign-in; no identity configuration |
| [.github](https://github.com/Xore-Inc/.github) | Organization profile and shared defaults for all repositories |

Some folders of this repository have moved to one of the repositories above and
are still built from here until [#5342](https://github.com/Xore-Inc/APIARY/issues/5342)
is done. A folder that starts an image build has no README of its own here (a
file in it would start the build); its link is in this table:

| Folder here | Lives in |
|---|---|
| `sandbox/` | [apiary-sandbox/sandbox](https://github.com/Xore-Inc/apiary-sandbox/tree/main/sandbox) |
| `ml-worker/` | [apiary-analysis/ml-worker](https://github.com/Xore-Inc/apiary-analysis/tree/main/ml-worker) |
| `llm-worker/` | [apiary-analysis/llm-worker](https://github.com/Xore-Inc/apiary-analysis/tree/main/llm-worker) |
| `vault-worker/` | [apiary-analysis/vault-worker](https://github.com/Xore-Inc/apiary-analysis/tree/main/vault-worker) |
| `auth-events-worker/` | [apiary-analysis/auth-events-worker](https://github.com/Xore-Inc/apiary-analysis/tree/main/auth-events-worker) |

## Read next

| Guide | Covers |
|---|---|
| [branding/](branding/) / [live specimen](https://xore-inc.github.io/APIARY/) | Canonical logos, favicons, social assets, web theme starter, design tokens, and printable brand guide |
| [docs/CGNAT-DEPLOYMENT.md](docs/CGNAT-DEPLOYMENT.md) | **Start here to deploy.** Home + VPS setup, Arcane, firewall, DNS, boot-safe networking |
| [docs/ARCANE-GIT-SYNC.md](docs/ARCANE-GIT-SYNC.md) | How a repo commit reaches a live home stack: the directory-aware Git sync model, cutover procedure, and confirmed Arcane v2.8.0 platform limitations |
| [docs/KEYCLOAK-OPERATIONS.md](docs/KEYCLOAK-OPERATIONS.md) | Complete Keycloak/Arcane deployment, secret provisioning, administrator/MFA bootstrap, VPS gateways, validation, backup, rebuild, and troubleshooting runbook |
| [docs/HOMESERVER-DISK-LAYOUT.md](docs/HOMESERVER-DISK-LAYOUT.md) | Physical disk layout of the homeserver and an Ubuntu autoinstall template to reproduce it |
| [docs/BACKUP-ESSENTIALS.md](docs/BACKUP-ESSENTIALS.md) | What is backed up so the stack can be rebuilt, where the copy goes (the homeserver USB disk), and the full restore procedure |
| [scripts/install.sh](scripts/install.sh) | Single entry point for host provisioning — `sudo ./scripts/install.sh --profile home\|vps`, which dispatches to the installer below (or [scripts/install-vps.sh](scripts/install-vps.sh)) with that profile's answers file. Both share their retry/step/logging framework via [scripts/lib/install-common.sh](scripts/lib/install-common.sh) ([#1609](https://github.com/Xore/APIARY/issues/1609)) |
| [scripts/install-homeserver.sh](scripts/install-homeserver.sh) | Unattended provisioning script (Docker, GPU/NVIDIA, WireGuard, Arcane, the stacks themselves) for a manually-installed base Ubuntu system — fill in [scripts/install-homeserver.conf.example](scripts/install-homeserver.conf.example) first, same idea as a Windows `autounattend.xml` answer file. First cut, see [#518](https://github.com/Xore/APIARY/issues/518) |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | System architecture and data flow — trust boundaries, container map, event ingestion, correlation/enrichment (p0f, HASSH/JA3/JA4, GeoIP), payload lifecycle, sandbox detonation, evidence types (4 diagrams) |
| [docs/SENSORS.md](docs/SENSORS.md) | The sensor table, resource budgets, investigation UIs, SNARE+TANNER, Suricata, Arkime, and how real attacker IPs survive the tunnel |
| [docs/OPERATIONS.md](docs/OPERATIONS.md) | Persona inventory, the seeded cowrie filesystem, GeoIP, and how to actually read the data (dashboard, Kibana, Arkime, backups) |
| [docs/ip-reporting-plan.md](docs/ip-reporting-plan.md) | Defensive IP-blocklist reporting (AbuseIPDB/Blocklist.de), dry-run by default |
| [docs/community-threat-intel-sharing.md](docs/community-threat-intel-sharing.md) | Decision: community threat-intel sharing (T-Pot's `ewsposter`/`hpfeeds`) declined, and why |
| [docs/persona-design.md](docs/persona-design.md) | Outbound network policy per honeypot, and host-naming/banner/placement guidance |
| [docs/analysis/ghidra/README.md](docs/analysis/ghidra/README.md) | Static analysis pipeline: headless Ghidra, local AI triage, fuzzy hashing/structural parsing |
| [docs/payload-analysis-workbench.md](docs/payload-analysis-workbench.md) | Unified payload workbench: typed analyzer registry, immutable recipes, fan-out, status, security, deployment and rollback |
| [docs/sandbox/README.md](docs/sandbox/README.md) | The Linux KVM/libvirt detonation sandbox |
| [docs/CI-CD.md](docs/CI-CD.md) | Repository automation, deployment environments, runner setup |
| [docs/CONTAINER-UPDATES.md](docs/CONTAINER-UPDATES.md) | How to check pinned images for updates, assess compatibility, verify empirically, and pin by digest |
| [docs/TESTING.md](docs/TESTING.md) | The three testing tiers -- CI, live feature smoke tests, and the full clean-reinstall release gate -- and how to repeat each one |
| [docs/HOMESERVER-VAR-RECOVERY.md](docs/HOMESERVER-VAR-RECOVERY.md) | Runbook for a homeserver whose `/var` was lost — diagnose, re-create the filesystem, restore the essentials archive, rebuild Arcane/Keycloak/ELK/stacks/runners, recover Swarm quorum, verify; includes the #3708 incident record |
| [docs/STACK-REBUILD.md](docs/STACK-REBUILD.md) | Runbook for a full deliberate reset — stop order, what's preserved vs wiped, and the ordering/permission pitfalls to avoid |
| [deploy-profiles/](deploy-profiles/) | Named deployment shapes (full / ICS-only / web-only) — which of the 28 split home stacks run for a given deployment, plus a validator catching cross-stack drift before deploy |
| [docs/RECOVERY.md](docs/RECOVERY.md) | `factory-reset.sh` — one entry point for "back up, optionally wipe/reset, restart" on the same host |
| [docs/WORK-LEDGER.md](docs/WORK-LEDGER.md) | What order work happens in, and how issues are claimed/reviewed |
| [docs/ml-worker-plan.md](docs/ml-worker-plan.md), [docs/gpu-llm-analysis-worker.md](docs/gpu-llm-analysis-worker.md), [docs/gpu-ml-worker-acceleration.md](docs/gpu-ml-worker-acceleration.md) | The homeserver's NVIDIA GPU running local LLM log/payload analysis and CUDA-accelerated anomaly detection — no data leaves the machine |

Work is tracked in [GitHub issues](https://github.com/Xore/APIARY/issues).

## Local Aikido scans (pre-commit / pre-push)

Commits and pushes are scanned locally with Aikido (SAST, secrets, IaC, and changed dependency manifests); new high or
critical findings block. No GitHub secret or CI job is involved. Install once per clone:

```bash
scripts/install-aikido-hooks.sh
```

`git worktree` checkouts share the setting. Findings are triaged, never suppressed; `git commit --no-verify` is for
emergencies only and is logged. If a scanner is unavailable the hook warns loudly and lets the commit through (fail-open).
Details, tooling, credentials and the PR-body line: [docs/aikido-local-scans.md](docs/aikido-local-scans.md).

## Containment & safety — read this

The honeypot now runs **on your home network**. Higher-interaction sensors
(Dionaea captures live malware; SNARE/TANNER evaluate payloads) are genuinely
hostile-adjacent. Protect your LAN:

- Keep `HP_BIND=10.8.0.2` — sensors bind the WireGuard interface only, never the
  home LAN.
- The `honeynet` / `tanner_local` bridges have no route to your other stacks;
  **do not** attach them to anything real. Never mount the Docker socket.
- Ideally run this on a **dedicated host or VLAN** that can only reach the VPS
  over WireGuard, not the rest of your LAN. Firewall the honeypot host off from
  internal subnets.
- All third-party images (Dionaea, Conpot, SNARE/TANNER, ELK) need a live
  `docker compose pull`/`build` to confirm tags — verify against upstream before
  trusting them.
- Attacker IPs are personal data (GDPR) — keep logs access-controlled and
  short-lived.

> Prefer to keep attackers off your LAN entirely? Run this whole stack **on the
> VPS** instead: set `HP_BIND=0.0.0.0`, skip the `vps/` tunnel stack, and expose
> the ports directly. You lose nothing but the tunnel.

## License

Apache License 2.0, see [LICENSE](LICENSE). Vendored and build-time
third-party code keeps its own licence; [NOTICE](NOTICE) lists each part and
where its licence text lives. Security reports: [SECURITY.md](SECURITY.md).
