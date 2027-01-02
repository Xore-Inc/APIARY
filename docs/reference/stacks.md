---
title: Stacks
description: Every Docker Swarm stack, what it does and where it runs.
editUrl: false
generated: true
---

> [!NOTE]
> This page is generated from the stack files in `swarm/stacks/` and in the module repositories. Change that, not this page.

71 stacks: 39 for the system, and one for each of the [32 sensors](sensors/index.md).

| Stack | What it does | Services | Runs on |
| --- | --- | --- | --- |
| [alertmanager](../../swarm/stacks/alertmanager/stack.yml) | Sends the mail for alerts. Silent until a mailbox is set up | `alertmanager` | Home server |
| [auth-events-worker](https://github.com/Xore-Inc/apiary-analysis/blob/main/stacks/auth-events-worker/stack.yml) | Counts failed sign-ins and raises alerts | `auth-events-worker` | Home server |
| [backend-api](https://github.com/Xore-Inc/apiary-backend/blob/main/stacks/backend-api/stack.yml) | The backend: every read and write of the dashboard goes through it | `api`, `mounted` | Home server |
| [backend-workers](https://github.com/Xore-Inc/apiary-backend/blob/main/stacks/backend-workers/stack.yml) | Background jobs: alerts, reports, enrichment, list of captured files | `worker`, `importer`, `enrichment`, `payload-inventory`, `cowrie-download-readable`, `services-adapter` | Home server |
| [canary](../../swarm/stacks/canary/stack.yml) | Test page without any rights, to check that a deployment works | `web` | Any manager |
| [canarytokens-redis](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/canarytokens/companions/canarytokens-redis/stack.yml) | Storage for the bait links and files | `redis` | Home server |
| [cape-mongo](https://github.com/Xore-Inc/apiary-sandbox/blob/main/swarm/stacks/cape-mongo/stack.yml) | Database of the CAPE sandbox | `mongo` | Home server |
| [ci-mirror-homeserver](../../swarm/stacks/ci-mirror-homeserver/stack.yml) | Local copy of container images for CI | `mirror` | Home server |
| [ci-mirror-precision](../../swarm/stacks/ci-mirror-precision/stack.yml) | Local copy of container images for CI | `mirror` | Second server |
| [dashboard](../../swarm/stacks/dashboard/stack.yml) | The website for analysts | `dashboard` | Home server |
| [dashboard-sessions](../../swarm/stacks/dashboard-sessions/stack.yml) | Who is signed in to the dashboard | `valkey` | Home server |
| [document-pages](https://github.com/Xore-Inc/apiary-analysis/blob/main/stacks/document-pages/stack.yml) | Draws the pages of captured PDF files as still pictures | `document-pages` | Home server |
| [edge-arkime](../../swarm/stacks/edge-arkime/stack.yml) | Sign-in in front of Arkime | `socat`, `oidc` | Public server |
| [edge-evebox](../../swarm/stacks/edge-evebox/stack.yml) | Sign-in in front of EveBox | `socat`, `oidc` | Public server |
| [edge-kibana](../../swarm/stacks/edge-kibana/stack.yml) | Sign-in in front of Kibana | `socat`, `oidc` | Public server |
| [edge-tanner](../../swarm/stacks/edge-tanner/stack.yml) | Sign-in in front of the TANNER website | `socat`, `oidc` | Public server |
| [elasticsearch](../../swarm/stacks/elasticsearch/stack.yml) | The database for all events and results | `es` | Home server |
| [elk](../../swarm/stacks/elk/stack.yml) | Reads the log files into Elasticsearch, plus EveBox and Arkime | `filebeat`, `evebox`, `pcap-sync`, `arkime-capture`, `arkime-viewer`, `extracted-file-importer`, `zeek-proxy` | Home server |
| [galah-broker](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/galah/companions/galah-broker/stack.yml) | Lets the galah sensor ask the AI model, and nothing else | `broker` | Any manager |
| [ghidra](https://github.com/Xore-Inc/apiary-analysis/blob/main/stacks/ghidra/stack.yml) | Reads the code of captured files, without running them | `ghidra`, `statictools`, `revdeck`, `ollama-loopback` | Home server |
| [honeyfs-implant](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/cowrie/companions/honeyfs-implant/stack.yml) | Puts bait accounts from the dashboard into the files of the SSH sensor | `implant` | Home server |
| [host-gateway](https://github.com/Xore-Inc/apiary-backend/blob/main/stacks/host-gateway/stack.yml) | Gives other machines controlled access to captured files | `gateway` | Home server |
| [init](../../swarm/stacks/init/stack.yml) | Keeps the location database and the list of known scanners current | `geoipupdate`, `threat-cidrs-refresh` | Home server |
| [keycloak](../../swarm/stacks/keycloak/stack.yml) | Accounts and sign-in | `postgres`, `keycloak` | Home server |
| [kibana](../../swarm/stacks/kibana/stack.yml) | Free search in the database | `kibana` | Home server |
| [llm](https://github.com/Xore-Inc/apiary-analysis/blob/main/stacks/llm/stack.yml) | Runs the AI models on the graphics card | `ollama` | Home server |
| [llm-bench](https://github.com/Xore-Inc/apiary-analysis/blob/main/stacks/llm-bench/stack.yml) | Compares AI models. Off unless a comparison runs | `bench-ollama`, `relay` | Home server |
| [llm-worker](https://github.com/Xore-Inc/apiary-analysis/blob/main/stacks/llm-worker/stack.yml) | Lets the AI describe sessions | `llm-worker` | Home server |
| [ml-worker](https://github.com/Xore-Inc/apiary-analysis/blob/main/stacks/ml-worker/stack.yml) | Scores how unusual an event is | `ml-worker` | Home server |
| [payload-analysis](https://github.com/Xore-Inc/apiary-analysis/blob/main/stacks/payload-analysis/stack.yml) | Sorts captured files and checks them with YARA rules | `payload-dedupe`, `yara-scanner` | Home server |
| [tanner-redis](https://github.com/Xore-Inc/apiary-sensors/blob/main/addons/tanner/companions/tanner-redis/stack.yml) | Storage for tanner | `redis` | Home server |
| [token-edge](../../swarm/stacks/token-edge/stack.yml) | Answers the web address of the DNS bait links on the public server | `edge` | Public server |
| [utilities](../../swarm/stacks/utilities/stack.yml) | Watches disk space and containers, deletes old logs, reports addresses | `log-maintenance`, `docker-socket-proxy`, `disk-space-monitor`, `autoheal`, `docker-hygiene`, `reporter` | Home server |
| [vps-capture](../../swarm/stacks/vps-capture/stack.yml) | Records network traffic on the public server | `zeek`, `huginn-sidecar` | Public server |
| [vps-edge](../../swarm/stacks/vps-edge/stack.yml) | Passes web requests from the public server to the home server | `http`, `snare`, `canarytokens`, `hellpot`, `galah`, `keycloak`, `dashboard`, `canarytokens-dns`, `oidc-traefik` | Public server |
| [vps-portbridge](../../swarm/stacks/vps-portbridge/stack.yml) | Passes all other connections to the sensors | `p0f`, `portbridge`, `log-maintenance`, `blackhole-refresh` | Public server |
| [vps-suricata](../../swarm/stacks/vps-suricata/stack.yml) | Recognises known attacks in the network traffic | `suricata`, `rules-refresh`, `log-maintenance` | Public server |
| [vps-traefik](../../swarm/stacks/vps-traefik/stack.yml) | Receives all web requests and sorts them by name | `traefik` | Public server |
| [website](../../swarm/stacks/website/stack.yml) | The public project website | `web` | Public server |
