# keycloak: Keycloak + PostgreSQL on the homeserver (#3596, swarm phase 9 leg B)

The identity tier as one stack, both services pinned to
`node.hostname == supermicro`, with the same image digests and the same PGDATA
volume as under Compose before.

## Paths

| From | To | How |
|---|---|---|
| Every OIDC client (dashboard, Arcane, the VPS `oidc-*` gateways) | Keycloak | the public issuer → VPS Traefik → `socat-hp-keycloak` → `10.8.0.2:18080` over `wg0` (unchanged) |
| `hp-auth-events-worker` | Keycloak | `http://10.8.0.2:18080` from its bridge (the guard's local-bridge exemption) |
| Keycloak | Postgres | `postgres:5432` on the internal overlay `data` (`10.200.32.0/24`), `endpoint_mode: dnsrr` |
| host tools (`backup-essentials`, `backup-honeypot.sh`, `keycloak/backup.sh`, `restore.sh`) | Postgres | `docker exec` into the task, found by `scripts/lib/task-container.sh` |

`18080` is a host-mode port, so it binds every homeserver address. It is in
`ops/firewall/hosts/homeserver-swarm-host-ports.txt`; `home-swarm-host-guard`
drops every NEW flow to it except the VPS on `wg0` and local containers to
`10.8.0.2`. From the LAN, port 18080 on the homeserver must time out.
Postgres publishes nothing, and the management port 9000 stays unpublished.

Networks: `data` (internal, both services) and `egress` (`10.200.33.0/24`,
**not** internal, Keycloak only). `egress` carries outbound SMTP/recovery and is
what lets swarm publish the host-mode port at all (phase 9 gate G1).

## Files (no secret or domain in git)

Read-only binds from `/var/dockge/stacks/honeypot-keycloak`, which stays the
source of these files. No Arcane sync writes there: `swarm-keycloak` only knows
the stack file. An operator copies `keycloak/` after a merge that changes it
([how](../../../docs/KEYCLOAK-OPERATIONS.md#files-on-the-homeserver)):

- `secrets/` at `/run/secrets/keycloak`: `postgres-password`, and the
  **`public-domain`** file. The entrypoint reads the first line, refuses to
  start if it is missing, empty or not a bare hostname, and derives
  `KEYCLOAK_PUBLIC_DOMAIN` (realm render) and `KC_HOSTNAME=https://auth.<domain>`.
  Create it from the stack `.env`, `root:root` `0440` like the other secrets:

  ```bash
  sudo sh -c 'umask 337; . /var/dockge/stacks/honeypot-keycloak/.env;
    printf "%s\n" "$KEYCLOAK_PUBLIC_DOMAIN" > /var/dockge/stacks/honeypot-keycloak/secrets/public-domain'
  ```
- `theme/apiary/` and `keycloak/realm/`.

The volume is the Compose one, `honeypot-keycloak_keycloak-postgres`, declared
`external: true` (reused in place, never copied).

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".

A newer Keycloak migrates its database at the first start, so take a `pg_dump`
before every version bump: going back then means the previous digest plus
`keycloak/restore.sh`. Never `stackctl remove` this stack (#3884).

## Fresh install

`scripts/install-homeserver.sh` deploys no swarm stack: it stops with the name
of the missing stack, and goes on once `ops/swarm/stackctl.py ensure keycloak`
has it running (`docs/STACK-REBUILD.md`).
