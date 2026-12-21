# dashboard (#3592 group 6, #3587 phase E)

The dashboard (Xore-Inc/apiary-dashboard) as a stack pinned to the homeserver
(`node.labels.sensor == true`), in place: same image digest, port, settings,
secrets directory and host paths as the Compose `dashboard` service of the
Arcane project `apiary-dashboard` (`hp-apiary-dashboard`). That service stays
in the dashboard repo's `arcane/home/apiary-dashboard/` behind the `legacy`
profile, stopped with `restart=no`, as the rollback (#3956).

| Need | From | Network |
|---|---|---|
| The VPS (Traefik → `vps-edge` `dashboard-next` socat) | host-mode port `19092` → `3000`, guarded (`homeserver-swarm-host-ports.txt`) | `front` (not internal) |
| Backend API | `backend-service:8081`, `backend-service-mounted:8082` | `backend-api_bff` |
| Sessions and pending sign-ins | `dashboard-sessions_valkey:6379` | `dashboard-sessions_store` |
| OIDC issuer (public URL) | outbound | `front` |
| Secrets, export identity registry | `/var/dockge/stacks/apiary-dashboard/secrets` (read-only bind, group 977) | none |
| Live view sockets (APIARY#4220) | `/run/apiary-live/sock` (read-only bind, group 963) | none |
| BFF request log | `/opt/stacks/apiary/logs/dashboard-bff` | none |

The session store does not move: the stack's task talks to the same Valkey
task the Compose relay forwarded to, so a cutover or a redeploy keeps every
session. The relay (`hp-apiary-dashboard-oidc-sessions-relay`) is a stopped
rollback copy from the cutover on.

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

## Cutover (2026-12-21)

1. Baseline: `/readyz`, `/healthz` 200 and `/` 307 on `10.8.0.2:19092`, the
   public `/healthz`, a signed-in Playwright session, the session store's
   key count.
2. Write `service-token` and `stack.env` (above). Add `tcp 19092` to the
   installed guard list and re-apply `home-swarm-host-guard`.
3. Stop `hp-apiary-dashboard` and `hp-apiary-dashboard-oidc-sessions-relay`
   with `restart=no` (they hold 19092 and the store name).
4. `ops/swarm/stackctl.py ensure dashboard`.
5. Prove: the task `healthy` on `supermicro`; `/readyz`, `/healthz` 200 and `/`
   307 on `10.8.0.2:19092` and the public `/healthz`; the earlier session still
   signed in; the Playwright authorization check; a live-view socket reachable.
6. Install the new `/etc/apiary/overlay-attach.txt` (the `connect` line for
   the Compose dashboard is gone) and sync the `apiary-dashboard` project files
   only, so the live files carry the legacy profile.

## Rollback

```bash
docker service scale dashboard_dashboard=0
# on the homeserver:
for c in hp-apiary-dashboard-oidc-sessions-relay hp-apiary-dashboard; do
  docker update --restart=unless-stopped $c && docker start $c
done
docker network connect backend-api_bff hp-apiary-dashboard
```

The Compose dashboard reads the same secrets directory and the same session
store through its relay, so sessions survive a rollback too. Never
`stackctl remove` this stack; scale it to 0.
