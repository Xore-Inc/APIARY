# backend-api (#3592 group 5, #3587 phase E)

The two HTTP services of the Rust backend as a stack pinned to the homeserver
(`node.labels.sensor == true`), in place: same routes, settings, volumes and
host paths as the Compose services they replace.

| Service | Replaces | Port | Aliases on `bff` |
|---|---|---|---|
| `api` | `backend-service` (`hp-apiary-backend`, project `honeypot-dashboard-backend`) | 8081, mTLS 8443 | `backend-service`, `backend-api` |
| `mounted` | `backend-service-mounted` (`hp-apiary-backend-mounted`, project `honeypot-dashboard`) | 8082, mTLS 8444 | `backend-service-mounted`, `backend-api-mounted` |

Both run the GHCR build of `arcane/home/honeypot-dashboard/backend-service`
pinned by digest, the same digest as the `backend-workers` stack. How a new
backend build reaches them: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md).
The Compose services stay behind the `legacy` profile, stopped with
`restart=no`, as the rollback (#3956).

## Where each dependency comes from

| Need | From | Network |
|---|---|---|
| The dashboard | `backend-service:8081`, `backend-service-mounted:8082` (unchanged URLs) | `bff` (encrypted, attachable) |
| Elasticsearch | `elasticsearch:9200`, CA `/etc/apiary/es-ca` | `apiary-es` |
| Ollama (LLM search, reports) | `ollama:11434` | `llm_ollama` |
| Filebeat stats (source health) | `filebeat:5066` | `elk_metrics` |
| Canarytokens API, honeyfs implant | `10.8.0.2:19426`, `10.8.0.2:19428` | `egress` (not internal) |
| Services adapter | unix socket in the volume `services-adapter-socket` | none |
| Spools, results, uploads, request logs | the same host binds as in Compose | none |
| Audit and config history, script payloads | volume `dashboard-state` | none |

The dashboard stack (group 6, `swarm/stacks/dashboard`) joins `backend-api_bff`
itself. Until then the Compose dashboard was attached there through
overlay-attach.

**mTLS listeners (#3870).** They keep running inside the tasks on 8443/8444
and answer on `bff`. Compose also published them on the fibre link only
(`10.254.250.1:18481/18482`). A swarm host-mode port binds every address of
the node, so they are not published; nothing connected to them at the
cutover. Decision (Xore, 2026-12-21): they stay unpublished. A dashboard on
precision reaches them as a task on the encrypted `bff` overlay
([`docs/BACKEND-TLS.md`](../../../docs/BACKEND-TLS.md), "A dashboard on
precision"); never a host publish.

## Secrets (once, from stdin, never on a command line)

On the homeserver, from the live Compose files:

```bash
a=/var/dockge/stacks/honeypot-dashboard-backend
m=/var/dockge/stacks/honeypot-dashboard
s() { sudo sed -n "s/^$2=//p" "$1" | tr -d '\n' | docker secret create "backend-api_$3_v1" -; }
s $a/.env BACKEND_ES_PASSWORD api_es_password
s $m/.env BACKEND_MOUNTED_ES_PASSWORD mounted_es_password
s $a/.env HONEYPOT_SELF_IPS self_ips
s $a/.env DASHBOARD_SERVICE_TOKEN service_token
s $a/.env ACTOR_ASSERTION_PUBLIC_KEY actor_assertion_public_key
s $a/.env DEV_SERVICE_TOKEN dev_service_token
s $a/.env DEV_ACTOR_ASSERTION_PUBLIC_KEY dev_actor_assertion_public_key
s $a/share-link.env SHARE_LINK_SECRET share_link_secret
s $a/.env CANARY_SECRET_KEY canary_secret_key
s $m/.env LIVE_VIEW_KEY live_view_key
```

Both projects carry the same service token, assertion keys, self addresses
and share-link secret. To rotate one, create `_v2` the same way, bump the name
in `stack.yml` and deploy.

## Cutover

1. Record `/readyz` and `/healthz` of both Compose services, a signed read,
   and the newest line of each request log.
2. Stop `hp-apiary-backend` and `hp-apiary-backend-mounted` with
   `restart=no` (one writer on the audit file and the worker loops).
3. `ops/swarm/stackctl.py ensure backend-api`.
4. Attach the dashboard: `overlay-attach` (or `docker network connect
   backend-api_bff hp-apiary-dashboard` for the running container).
5. Prove: both tasks `healthy` on `supermicro`; `/readyz` and `/healthz` 200
   from the dashboard's network; a write through the API; the request logs
   advance; the dashboard's pages answer.
6. Sync the Compose projects `honeypot-dashboard-backend` and
   `honeypot-dashboard` (files only) so the live files carry the legacy
   profile.

## Rollback

```bash
docker service scale backend-api_api=0 backend-api_mounted=0
# on the homeserver:
for c in hp-apiary-backend hp-apiary-backend-mounted; do
  docker update --restart=unless-stopped $c && docker start $c
done
```

Since the dashboard is a stack (group 6) it reaches the backend only on
`backend-api_bff`, so also attach the Compose services there under their
names:

```bash
docker network connect --alias backend-service backend-api_bff hp-apiary-backend
docker network connect --alias backend-service-mounted backend-api_bff hp-apiary-backend-mounted
```

## Later: precision

Moving both services off the sensor host behind the host gateway (#3582
D1/D3, stack `host-gateway`) is a separate step: the host paths then come from
the gateway, the audit files get their own volume on precision, and the
placement changes to `node.labels.sensor == false`.
