# vps-edge (#3595, #3587 phase H step 4)

The VPS's APIARY bridges to the homeserver and the Traefik dashboard's login
gateway, as a stack pinned to the edge node (`node.labels.edge == true`):

| service | was (Compose) | network, alias | forwards to |
|---|---|---|---|
| `http`, `snare`, `canarytokens`, `hellpot`, `galah`, `keycloak` | `socat-hp-<name>` | `vps-edge_proxy`, `socat-hp-<name>` | `10.8.0.2`, the same ports as before |
| `dashboard-next` | `socat-hp-dashboard-next` | `vps-edge_dashboard`, `socat-hp-dashboard-next` | `10.8.0.2:19092` |
| `canarytokens-dns` | `socat-hp-canarytokens-dns` | host network, UDP6 `:53` | `10.8.0.2:19354` |
| `oidc-traefik` | `oidc-traefik` | `vps-edge_traefik-gw`, `oidc-traefik` | `traefik:8081` |

`dashboard-next` runs with `endpoint_mode: dnsrr` (#4984), and Traefik reaches
it as `tasks.dashboard-next`, which resolves to the task IP only. The alias
`socat-hp-dashboard-next` is not safe to route to: on 2026-12-21 the overlay's
load-balancer sandbox lost its link, the VIP 10.200.61.2 stopped answering, and
the alias kept returning that VIP next to the task IP even after the switch to
dnsrr (#4998). The trigger was a direct restart of Traefik's task container, see
"Never restart a task's container" in `../vps-traefik/README.md`.

To check for the same fault on any overlay of a node:

```bash
# as root; prints every load-balancer sandbox whose link is down (none expected)
for ns in /run/docker/netns/lb_*; do
  nsenter --net="$ns" ip -o link show eth0 | grep -q LOWERLAYERDOWN && echo "$ns"
done
```

Force-updating the services does not repair it. A dockerd restart or a reboot
should (not tried yet).

The gateways for Kibana, EveBox, Arkime and TANNER moved into their own
`edge-*` stacks, next to their socats, as the service `oidc` on that stack's
`front` overlay. They keep the alias `oidc-<app>`.

Traefik is still Compose (until step 5), and it joins all seven overlays, so
`traefik/dynamic.yml` keeps every service URL. The overlays are attached by
`apiary-overlay-attach` (`connect` lines in
`ops/swarm/hosts/vps-overlay-attach.txt`) rather than listed in its compose
file. That way, when dockerd restores Traefik at boot, it comes up on its
bridges without waiting for swarm, and the overlays follow once the stacks
exist. On a VPS rebuild, run `vps/oidc-gateway-config.sh` before the stacks
start.

The Compose services stay defined behind `profiles: [legacy]` as the
rollback.

## OIDC gateway settings

oauth2-proxy reads three files from `/root/vps/secrets/oidc/<client>`, which
is mounted read-only at `/run/secrets/oidc`:

- `client-secret` and `cookie-secret`, as before
  (`docs/KEYCLOAK-OPERATIONS.md`).
- `gateway.cfg`, written by `vps/oidc-gateway-config.sh` from the VPS `.env`.
  It holds the issuer, logout and redirect URLs, the settings that name the
  public domain and so are not in git.

After a Keycloak import, `sync-client-secrets.sh` rewrites `client-secret`
and runs `docker service update --force` on the gateway's swarm service. It
falls back to recreating the Compose copy only when the swarm service does
not exist.

## Cutover

The stack and Compose copies forward to the same place, and Traefik sits on
both networks. Running both for a short while is harmless: a name resolves
to either copy, and either one answers.

1. Baseline: probe every public route (APIARY and non-APIARY) for its status
   code.
2. On the VPS, run `vps/oidc-gateway-config.sh`.
3. Run `stackctl ensure vps-edge`, then `stackctl ensure edge-kibana` (and
   the same for evebox, arkime and tanner). Wait until every task is
   healthy.
4. Install the merged `vps/docker-compose.yml` and
   `ops/swarm/hosts/vps-overlay-attach.txt` as `/etc/apiary/overlay-attach.txt`
   (timestamped backups first). Do not run a plain `up`. Then run
   `systemctl restart apiary-overlay-attach`, which connects the running
   Traefik to the seven overlays without restarting it.
5. Prove each new copy directly before the old one goes. From a throwaway
   container on the overlay:
   - each socat alias connects;
   - each gateway answers `/__apiary_ping` with 200;
   - `/oauth2/start` redirects to the issuer with the app's `redirect_uri`.
6. Stop the Compose copies, then run `docker update --restart=no` on them
   (#4918).
7. Probe every public route again. The results must match the baseline.

## Rollback

```bash
# on the VPS
docker update --restart=unless-stopped <the Compose copies>
docker start <the Compose copies>
# from the workstation
ops/swarm/stackctl.py pause vps-edge
ops/swarm/stackctl.py pause edge-kibana   # and the other edge-* stacks
```

With the stacks paused, the old names resolve only to the Compose copies
again. `tasks.dashboard-next` exists only in the stack: point the
`honeypot-dashboard` URL in the live `dynamic.yml` back at
`http://socat-hp-dashboard-next:8092`. `stackctl pause` on an `edge-*` stack
also pauses its socat. Bring that socat's Compose copy back too, with
`docker compose --profile legacy up -d socat-hp-<app>`.

## The Keycloak relay's own way out

`keycloak` is also attached to `vps-keycloak-egress`, a bridge on the VPS that nothing
else uses. `vps/homeserver-admin-guard.sh` lets that bridge open Keycloak's port on the
homeserver, lets Arcane's edge agent open Arcane's port, and drops every other flow
from this host to the homeserver's admin ports. `vps/install-homeserver-admin-guard.sh`
makes the network and has to run before this stack is deployed.
