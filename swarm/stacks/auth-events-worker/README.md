# auth-events-worker (#3592, #3587 phase E group 2)

`hp-auth-events-worker` from the Compose project `auth-events-worker` as a stack
pinned to the homeserver (`node.labels.sensor == true`). It runs the GHCR build
of `auth-events-worker/` by digest. It writes `auth-failure-events` through
`elasticsearch:9200` on the `apiary-es` overlay, and it polls Keycloak as
`keycloak:8080` on the overlay `keycloak_egress`, which the Keycloak stack owns.
Only this service joins it, so Keycloak is not updated.

## Secrets (once, from stdin, never on a command line)

On the homeserver:

```bash
sudo sed -n 's/^AUTH_EVENTS_ES_PASSWORD=//p' /var/dockge/stacks/auth-events-worker/.env | tr -d '\n' | docker secret create auth-events-worker_es_password_v1 -
sudo cat /var/dockge/stacks/auth-events-worker-secrets/client-secret | docker secret create auth-events-worker_client_secret_v1 -
```

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".
