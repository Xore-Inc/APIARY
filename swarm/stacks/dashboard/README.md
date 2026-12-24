# dashboard (#3592 group 6, #3587 phase E)

The dashboard (Xore-Inc/apiary-dashboard) as a stack pinned to the homeserver
(`node.labels.sensor == true`), in place: same image digest, port, settings,
secrets directory and host paths as the Compose `dashboard` service of the
former Arcane project `apiary-dashboard`.

| Need | From | Network |
|---|---|---|
| The VPS (Traefik → `vps-edge` `dashboard-next` socat) | host-mode port `19092` → `3000`, guarded (`homeserver-swarm-host-ports.txt`) | `front` (not internal) |
| Backend API | `backend-service:8081`, `backend-service-mounted:8082` | `backend-api_bff` |
| Sessions and pending sign-ins | `dashboard-sessions_valkey:6379` | `dashboard-sessions_store` |
| OIDC issuer (public URL) | outbound | `front` |
| Secrets, export identity registry | `/var/dockge/stacks/apiary-dashboard/secrets` (read-only bind, group 977) | none |
| Live view sockets (APIARY#4220) | `/run/apiary-live/sock` (read-only bind, group 963) | none |
| BFF request log | `/opt/stacks/apiary/logs/dashboard-bff` | none |

A redeploy keeps every session: they live in the `dashboard-sessions` stack.

## Host-local files

The secrets directory is the one the Compose service mounted (root:
deploy-runner, 0750, files 0440). Keycloak's
`provision-dashboard-oidc-secret.sh` rewrites `oidc-client-secret` there, and
`export-identities` / `export-identity-denylist` are re-read on every export
pull (APIARY#4432), so the files stay files instead of versioned swarm secrets.
A changed `oidc-client-secret`, key or token needs a task restart
(`docker service update --force dashboard_dashboard`); the export registry
does not.

Two files are new for the stack, written once from the Compose `.env`
(values never on a command line):

- `service-token`: the value of `SERVICE_TOKEN` (the stack reads
  `SERVICE_TOKEN_FILE`).
- `stack.env`: the settings that name the production domain, which never go
  into git (stacks get no `.env` interpolation, #3790). One `KEY=value` per
  line; the entrypoint accepts only `OIDC_ISSUER_URL`, `EXTERNAL_URL`,
  `HONEYPOT_DOMAIN`, `KIBANA_PUBLIC_URL`, `EVEBOX_PUBLIC_URL`,
  `ARKIME_PUBLIC_URL` and `SERVICE_ASSERTION_KID`, and refuses to start
  without `OIDC_ISSUER_URL` and `EXTERNAL_URL`.

```bash
d=/var/dockge/stacks/apiary-dashboard
sudo sh -ec '
  umask 0227
  sed -n "s/^SERVICE_TOKEN=//p" '"$d"'/.env | tr -d "\n" > '"$d"'/secrets/service-token
  grep -E "^(OIDC_ISSUER_URL|EXTERNAL_URL|HONEYPOT_DOMAIN|KIBANA_PUBLIC_URL|EVEBOX_PUBLIC_URL|ARKIME_PUBLIC_URL|SERVICE_ASSERTION_KID)=" '"$d"'/.env > '"$d"'/secrets/stack.env
  chown root:deploy-runner '"$d"'/secrets/service-token '"$d"'/secrets/stack.env'
```

The service assertion key id lives in `stack.env` beside the key file, so a
key rotation stays host-local: replace `service-assertion.key`, change
`SERVICE_ASSERTION_KID`, register the new public key with the backend, then
force a task restart.

## Deploying a dashboard release

[`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md), section "The
dashboard": re-pin the GHCR digest here in a PR, then
`ops/swarm/stackctl.py deploy dashboard`.

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".

Never `stackctl remove` this stack; scale it to 0.
