# auth-events-worker (#3592, #3587 phase E group 2)

`hp-auth-events-worker` from the Compose project `auth-events-worker` as a
stack pinned to the homeserver (`node.labels.sensor == true`). It runs the GHCR
build of `auth-events-worker/` by digest. It writes `auth-failure-events` through
`elasticsearch:9200` on the `apiary-es` overlay, and it polls Keycloak at its
published port `10.8.0.2:18080` from the stack's `egress` overlay. Joining the
Keycloak stack's networks would recreate Keycloak, so it doesn't. The Compose
service stays in `auth-events-worker/docker-compose.yml` behind the `legacy`
profile as the rollback.

## Secrets (once, from stdin, never on a command line)

On the homeserver:

```bash
sudo sed -n 's/^AUTH_EVENTS_ES_PASSWORD=//p' /var/dockge/stacks/auth-events-worker/.env | tr -d '\n' | docker secret create auth-events-worker_es_password_v1 -
sudo cat /var/dockge/stacks/auth-events-worker-secrets/client-secret | docker secret create auth-events-worker_client_secret_v1 -
```

## Cutover

1. Record the newest `auth-failure-events` document and the worker's last poll
   line.
2. `docker update --restart=no hp-auth-events-worker && docker stop hp-auth-events-worker`.
3. `ops/swarm/stackctl.py ensure auth-events-worker`.
4. Prove: the task runs on `supermicro` and is `healthy`, its log shows a
   Keycloak token and a completed poll, and the index takes new events (a
   failed test login against the realm is enough).
5. Sync the Compose project `auth-events-worker` so the live file carries the
   `legacy` profile.

## Rollback

```bash
docker service scale auth-events-worker_auth-events-worker=0
# on the homeserver:
docker update --restart=unless-stopped hp-auth-events-worker && docker start hp-auth-events-worker
```
