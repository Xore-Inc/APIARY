# vps-edge (#3595, #3587 phase H step 4)

The VPS's APIARY bridges to the homeserver and the Traefik dashboard's login
gateway, as a stack pinned to the edge node (`node.labels.edge == true`):

| service | was (Compose) | network, alias | forwards to |
|---|---|---|---|
| `http`, `snare`, `canarytokens`, `hellpot`, `galah` | `socat-hp-<name>` | `vps-edge_proxy`, `socat-hp-<name>` | `10.8.0.2`, the same ports as before |
| `keycloak` | `socat-hp-keycloak` | `vps-edge_proxy`, `socat-hp-keycloak` | `10.8.0.2:18080`, as an HTTP relay (below) |
| `dashboard` | `socat-hp-dashboard-next` | `vps-edge_dashboard`, `tasks.dashboard` | `10.8.0.2:19092` |
| `canarytokens-dns` | `socat-hp-canarytokens-dns` | host network, UDP6 `:53` | `10.8.0.2:19354` |
| `oidc-traefik` | `oidc-traefik` | `vps-edge_traefik-gw`, `oidc-traefik` | `traefik:8081` |

`dashboard` runs with `endpoint_mode: dnsrr` (#4984), and Traefik reaches it as
`tasks.dashboard`, which resolves to the task IP only. A network alias is not
safe to route to: on 2026-12-21 the overlay's load-balancer sandbox lost its
link, the VIP stopped answering, and the alias kept returning that VIP next to
the task IP even after the switch to dnsrr (#4998). The trigger was a direct
restart of Traefik's task container, see "Never restart a task's container" in
`../vps-traefik/README.md`.

### The old relay name (#3869)

`dashboard-next` is the same relay under its old name. Nothing routes to it. It
is the way back for the switch to `tasks.dashboard`, and it is removed once it
has had no request for 7 days. To check, on the VPS:

```bash
# requests Traefik sent to the old name (0 expected)
grep -c 'tasks.dashboard-next' /opt/stacks/apiary/logs/traefik/access.json*
# open connections to the old relay, from any client (0 expected)
docker exec "$(docker ps -qf name=vps-edge_dashboard-next)" grep -c ':1F9C [0-9A-F]*:[0-9A-F]* 01 ' /proc/net/tcp
```

Removing it: delete `dashboard-next` from `stack.yml`, deploy, and if
`docker service ls` still lists `vps-edge_dashboard-next`, remove that service
with `docker service rm vps-edge_dashboard-next`.

Traefik reaches the Keycloak relay as `tasks.socat-hp-keycloak` for a related
reason. After a reboot and a change of a service's networks, the containers can
keep the service's old VIP while the cluster records a new one and hands the old
address to the next container that starts on the overlay. The `tasks.` name is
always the running task. To compare the two for a service:

```bash
docker service inspect <service> --format '{{json .Endpoint.VirtualIPs}}'   # on a manager
docker exec "$(docker ps -qf name=vps-traefik_traefik)" nslookup <alias>     # on the VPS
```

After every start of a new service on `vps-edge_proxy`, open a sign-in page, not
only the root of the sign-in name.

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

Traefik (the `vps-traefik` stack) joins all seven overlays as external
networks, so `traefik/dynamic.yml` keeps every service URL. On a VPS rebuild, run `vps/oidc-gateway-config.sh` before the stacks
start.

## OIDC gateway settings

oauth2-proxy reads three files from `/root/vps/secrets/oidc/<client>`, which
is mounted read-only at `/run/secrets/oidc`:

- `client-secret` and `cookie-secret`, as before
  (`docs/KEYCLOAK-OPERATIONS.md`).
- `gateway.cfg`, written by `vps/oidc-gateway-config.sh` from the VPS `.env`.
  It holds the issuer, logout and redirect URLs, the settings that name the
  public domain and so are not in git.

After a Keycloak import, `sync-client-secrets.sh` rewrites `client-secret`
and runs `docker service update --force` on the gateway's swarm service.

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".

## The Keycloak relay's own way out

`keycloak` is also attached to `vps-keycloak-egress`, a bridge on the VPS that nothing
else uses. `vps/homeserver-admin-guard.sh` lets that bridge open Keycloak's port on the
homeserver, lets Arcane's edge agent open Arcane's port, and drops every other flow
from this host to the homeserver's admin ports. `vps/install-homeserver-admin-guard.sh`
makes the network and has to run before this stack is deployed.

It speaks HTTP, unlike the other bridges, because of one header. Keycloak
records the first address of `X-Forwarded-For` as the client's, in the sign-in
events and in the lockout record. The relay hands it exactly one address: the
one the delivery network reports for its own connection, or the peer's on a
direct connection. Host, path, cookies and `X-Forwarded-Proto` pass unchanged.
The rules, and the reason for each, are in `vps/keycloak-relay/nginx.conf`; its
image comes from CI like the other ones and is pinned by digest here.
