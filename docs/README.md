# Documentation map

> [!NOTE]
> The documentation is being rebuilt. The new pages start at
> [index.md](index.md) and are published at
> <https://xore-inc.github.io/APIARY/docs/>. This page lists the older ones
> until they are replaced.

Start here. The four pillar pages describe the system as it is deployed
today (post dashboard-cutover #1628, 2026-08-22); everything below them is
either a runbook, a design record, or a research note — labeled by what
kind of truth it holds.

## Start

| Page | Covers |
|---|---|
| [start/quick-start.md](start/quick-start.md) | one decoy and its events on one empty test machine (data path only, no dashboard) |

## Pillars — what the system *is*

| Page | Covers |
|---|---|
| [ARCHITECTURE.md](ARCHITECTURE.md) | system design: two-machine topology, trust boundaries, the dashboard tier, correlation surfaces, sandbox routes |
| [PIPELINES.md](PIPELINES.md) | data flow: ingestion → enrichment → indexing → worker loops → dashboard reads; payload lifecycle; full index catalog |
| [NETWORK.md](NETWORK.md) | network design: CGNAT pattern, ingress paths, source attribution, per-sensor isolation, Docker control surface |
| [SWARM-NETWORK.md](SWARM-NETWORK.md) | swarm network: WireGuard hub-and-spoke and fibre decisions, addressing and MTU, flow matrix, failure modes, swarm-plane firewall and rollback |
| [SWARM-GPU.md](https://github.com/Xore-Inc/apiary-analysis/blob/main/docs/SWARM-GPU.md) | swarm phase 7: the homeserver GPU as a generic resource, runtime config, GPU stack lint, which GPU services become stacks, rollout after the benchmark |
| [STORAGE.md](STORAGE.md) | storage: host tree contract, who-writes/who-reads, Elasticsearch layout, retention and growth bounds |

## Runbooks — how to operate it

| Page | Use when |
|---|---|
| [OPERATIONS.md](OPERATIONS.md) | day-2 operation of the fleet |
| [STACK-REBUILD.md](STACK-REBUILD.md) | rebuilding or migrating an Arcane-managed stack |
| [RECOVERY.md](RECOVERY.md) | something is down |
| [BACKUP-ESSENTIALS.md](BACKUP-ESSENTIALS.md) | backup scope and restore expectations |
| [HOMESERVER-VAR-RECOVERY.md](HOMESERVER-VAR-RECOVERY.md) | the homeserver's `/var` is lost: rebuild the disk, restore, bring the stacks, runners and Swarm back (worked from #3708) |
| [CONTAINER-UPDATES.md](CONTAINER-UPDATES.md) | updating images without breaking pinned contracts |
| [KEYCLOAK-OPERATIONS.md](KEYCLOAK-OPERATIONS.md) | identity-tier administration |
| [elasticsearch-security.md](elasticsearch-security.md) | Elasticsearch security and TLS: the CA, per-consumer users and roles, how consumers connect, rollback and rotation (#3981) |
| [aikido-local-scans.md](aikido-local-scans.md) | local Aikido scans on every commit and push: the hooks, tooling and credentials, fail-open choice, bypass log, PR-body line (#4190) |
| [BACKEND-TRUST-BOUNDARY.md](https://github.com/Xore-Inc/apiary-backend/blob/main/docs/BACKEND-TRUST-BOUNDARY.md) | backend credentials, actor assertions, enforcement modes; install/rotate/revoke/rollback |
| [READINGS.md](READINGS.md) | readings: the plain sentence beside a recorded line, made by fixed rules in the backend; how to add a rule, coverage |
| [vps/SSH-ACCESS.md](vps/SSH-ACCESS.md) | signing in to the public server: two ways in, how to check them, and what to do after a reinstall |
| [CI-CD.md](CI-CD.md) | how CI validates and ships changes |
| [TESTING.md](TESTING.md) | test surfaces per tier |
| [HOST-TUNING.md](HOST-TUNING.md) | host kernel/sysctl performance tuning (Rocky 10) |
| [deploy-profiles/README.md](deploy-profiles/README.md) | choosing which stacks a host runs |
| [llm-worker/README.md](https://github.com/Xore-Inc/apiary-analysis/blob/main/docs/llm-worker/README.md) | running the guarded LLM worker and its canaries |
| [sandbox/windows/runner/README.md](https://github.com/Xore-Inc/apiary-sandbox/blob/main/docs/sandbox/windows/runner/README.md) | how Windows detonation is triggered (not by GitHub Actions) |

## Deployment records — how it got this way

Point-in-time records kept because the decisions in them still bind:
[CGNAT-DEPLOYMENT.md](CGNAT-DEPLOYMENT.md) (the deployment pattern itself),
[ARCANE-GIT-SYNC.md](ARCANE-GIT-SYNC.md) (how commits reach the live host),
[MODULES.md](MODULES.md) (the other repositories and what is pinned from them),
[DASHBOARD-CUTOVER.md](DASHBOARD-CUTOVER.md) (the Go→TanStack/Rust cutover,
completed 2026-08-22), [KEYCLOAK-CUTOVER.md](KEYCLOAK-CUTOVER.md),
[HOMESERVER-DISK-LAYOUT.md](HOMESERVER-DISK-LAYOUT.md) (physical disks +
autoinstall), [ROCKY-10-MIGRATION.md](ROCKY-10-MIGRATION.md) (Rocky 10 support in
the installer), [PENTAGI.md](PENTAGI.md) (the out-of-band PentAGI stack on the
homeserver — how it runs, its config shape, and a host-side inotify finding).

## Design references — component deep-dives

[Sensors](SENSORS.md) · [severity and category of an event](EVENT-SEVERITY.md) · [sensor add-ons: example (#4112)](https://github.com/Xore-Inc/apiary-sensors/blob/main/docs/addons/EXAMPLE.md) ·
[sensor wiring inventory (#4112)](https://github.com/Xore-Inc/apiary-sensors/blob/main/docs/addons/INVENTORY.md) · [persona design](persona-design.md) ·
[deception extensions](DECEPTION-EXTENSIONS.md) ·
[FMC management-audit contract (#3215: specified, not built)](FMC-MANAGEMENT-AUDIT-CONTRACT.md) ·
[GeoIP/threat intel](GEOIP-THREAT-INTEL.md) ·
[tunnel attribution (portbridge join, #3573)](TUNNEL-ATTRIBUTION.md) ·
[payload workbench](payload-analysis-workbench.md) ·
[network isolation](honeypot-network-isolation.md) ·
[security model](understand/security-model.md) · [agent-intrusion threat model](agent-intrusion-threat-model.md) ·
[Ghidra/GPU analysis](gpu-docker-passthrough.md) ·
[GPU LLM analysis worker](https://github.com/Xore-Inc/apiary-analysis/blob/main/docs/gpu-llm-analysis-worker.md) ·
[KVM traffic analysis](https://github.com/Xore-Inc/apiary-sandbox/blob/main/docs/kvm-network-traffic-analysis.md) ·
[Windows 11 malware lab](https://github.com/Xore-Inc/apiary-sandbox/blob/main/docs/windows11-malware-lab-hardening.md) ·
[ES consume patterns](ES-CONSUME-PATTERNS.md) ·
[dionaea bistreams retention](dionaea-bistreams-retention.md) ·
[payload export to the public repo](PAYLOAD-EXPORT.md) ·
[knowledge store](https://github.com/Xore-Inc/apiary-analysis/blob/main/docs/knowledge-store-design.md)

Analysis and sandbox components:
[malware analysis pipeline](https://github.com/Xore-Inc/apiary-analysis/blob/main/docs/README.md) ·
[shared GPU job queue](https://github.com/Xore-Inc/apiary-analysis/blob/main/docs/gpu-queue/README.md) ·
[YARA sidecar](https://github.com/Xore-Inc/apiary-analysis/blob/main/docs/yara/README.md) (tree: `Xore-Inc/apiary-analysis:payload-analysis/yara/`) ·
[RE benchmark corpus](https://github.com/Xore-Inc/apiary-analysis/blob/main/docs/ghidra/benchmarks/corpus/README.md) ·
[injection gate protocol](https://github.com/Xore-Inc/apiary-analysis/blob/main/docs/ghidra/benchmarks/injection-gate-protocol.md) ·
[GHOSTS host stack](https://github.com/Xore-Inc/apiary-sandbox/blob/main/docs/sandbox/ghosts/README.md) ·
[Windows guest risk model](https://github.com/Xore-Inc/apiary-sandbox/blob/main/docs/sandbox/windows-guest-risk-config-model.md)

## Plans and evaluations — forward-looking or comparative

[Decisions](understand/decisions.md) · [WORK-LEDGER.md](WORK-LEDGER.md) ·
[ml-worker plan](https://github.com/Xore-Inc/apiary-analysis/blob/main/docs/ml-worker-plan.md) / [evaluation](https://github.com/Xore-Inc/apiary-analysis/blob/main/docs/ml-worker-evaluation.md) /
[GPU acceleration](https://github.com/Xore-Inc/apiary-analysis/blob/main/docs/gpu-ml-worker-acceleration.md) /
[coordination roadmap](https://github.com/Xore-Inc/apiary-analysis/blob/main/docs/ml-gpu-coordinated-roadmap.md) ·
[model evaluation](https://github.com/Xore-Inc/apiary-analysis/blob/main/docs/local-llm-model-evaluation.md) /
[use-case LLM benchmark](https://github.com/Xore-Inc/apiary-analysis/blob/main/docs/llm-benchmark.md) ·
[ip reporting plan](ip-reporting-plan.md) ·
[generated report storage](generated-report-storage.md) ·
[settings operations](settings-operations.md) ·
[community sharing policy](community-threat-intel-sharing.md) ·
[CAPE sandbox plan](https://github.com/Xore-Inc/apiary-sandbox/blob/main/docs/sandbox/cape/IMPLEMENTATION_PLAN.md) ·
[GHOSTS sandbox plan](https://github.com/Xore-Inc/apiary-sandbox/blob/main/docs/sandbox/ghosts/IMPLEMENTATION_PLAN.md) ·
[living analysis workstation research](https://github.com/Xore-Inc/apiary-sandbox/blob/main/docs/sandbox/windows_kimi/RESEARCH.md)

## Maps — generated views of the tree

[knowledge graph](architecture/graph-report.md) — auto-generated map of every
file, function and community in this repo, with an explorable viewer; indexed
from `graphify update .`

## Records — audit trails

[security fixes](security-fixes.md) ·
[prompt-injection suite record](https://github.com/Xore-Inc/apiary-analysis/blob/main/docs/llm-injection-suite-record.md) ·
[Cisco SD-WAN Manager coverage (#3488)](research/3488-cisco-sdwan-manager-kev.md) ·
[approved local-model qualification](https://github.com/Xore-Inc/apiary-analysis/blob/main/docs/ghidra/models/approval-record.md) ·
[manual ip-block design (#1662: kept for its still-binding decisions;
era references inside are historical)](dashboard-manual-ip-block-design.md)

Subdirectories (`analysis/`, `vps/`, `autoinstall/`,
`deploy-profiles/`) hold the same kinds of documents scoped to
their component. Every doc must be reachable from this page through links;
`benchmarks/` is exempt. `scripts/check-docs-reachable.py` enforces this in CI (#3332).

The design lab is not a `docs/` subdirectory: it lives at
[`branding/design-lab/`](../branding/design-lab/README.md), the single copy
since #3310 removed the duplicate fork this tree used to hold.
