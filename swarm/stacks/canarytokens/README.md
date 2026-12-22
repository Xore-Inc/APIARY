# canarytokens (#4839, #3587 phase G)

> `stack.yml` is generated from `addons/canarytokens/addon.yaml`, which also owns the image digest
> (#4112). Edit the manifest and run `scripts/apiary addon render`
> ([docs/addons/EXAMPLE.md](../../../docs/addons/EXAMPLE.md)).

The canarytokens platform from the Compose project `honeypot-canarytokens` as
a stack pinned to the homeserver (`node.hostname == supermicro`): `frontend`
(the token create/manage API the dashboard backend calls), `switchboard`
(the token channels), `http-router` (public token hits) and `adapter` (writes
`canarytokens.json` for Filebeat). The store is the `canarytokens-redis`
stack; the three Redis clients join its overlay and call it
`canarytokens-redis_redis`, so `hp-canarytokens-redis-relay` is out of the
path. The images are the GHCR builds of the Compose `build:` directories,
pinned by digest from the `image-digests` manifest of a `main` Containers run.

The Compose services stay as `legacy` rollback copies, and the
`honeypot-canarytokens` sync is files-only (`redeployPolicy: never`).

| Port | Service | Reached by |
|---|---|---|
| tcp 19426 | frontend :8082 | the dashboard backend (local bridge) |
| tcp 19427 | http-router :8083 | VPS `socat-hp-canarytokens` (Traefik) |
| udp 19354 | switchboard :5354 | VPS IPv6 53/udp bridge (#4779) |

All three are host-mode ports in the guard list
(`/etc/apiary/homeserver-swarm-host-ports.txt`): only the VPS hub on wg0 and
local bridges get through.

## The settings secret

The six per-deployment values the Compose project interpolated from its
`.env` are one external secret, `canarytokens_settings_vN`, with `KEY=VALUE`
lines: `CANARY_WG_PRIVATE_KEY_SEED`, `CANARY_PUBLIC_HOSTNAME`,
`CANARY_DNS_TOKEN_ZONE`, `CANARY_DNS_TOKEN_NS`, `CANARY_DNS_TOKEN_A`,
`CANARY_DNS_TOKEN_AAAA`. The entrypoint reads only those names, refuses to
start without a valid hostname and seed, and exports the settings the Compose
file derived from them (`CANARY_DOMAINS`, `CANARY_NXDOMAINS`,
`CANARY_PUBLIC_DOMAIN`, `APIARY_CANARY_*`). Values never enter git, a
command line or a log. Create it on the homeserver from the live `.env`,
unquoted, over stdin:

```bash
sudo grep -E '^CANARY_(WG_PRIVATE_KEY_SEED|PUBLIC_HOSTNAME|DNS_TOKEN_(ZONE|NS|A|AAAA))=' \
  /var/dockge/stacks/honeypot-canarytokens/.env \
  | sed -E 's/^([A-Z_]+)=["'\'']?([^"'\'']*)["'\'']?$/\1=\2/' \
  | docker secret create canarytokens_settings_v1 -
```

Rotate by creating `_v(N+1)` and changing the stack file. Changing the seed
invalidates every WireGuard token already issued.

## Cutover

1. Guard list from `main` (adds tcp 19426, tcp 19427, udp 19354), backup
   alongside.
2. Set the `honeypot-canarytokens` sync to `redeployPolicy: never` and sync it:
   files only, every container keeps its id.
3. Create the settings secret (above).
4. `docker stop hp-canarytokens-http-router hp-canarytokens-frontend
   hp-canarytokens-switchboard hp-canarytokens-adapter` (kept as the
   rollback), then `ops/swarm/stackctl.py ensure canarytokens`.
5. `docker stop hp-canarytokens-redis-relay` and install
   `ops/swarm/hosts/homeserver-overlay-attach.txt` from `main`.
6. Prove:
   - all four tasks run on `supermicro`, `healthy`;
   - a self-test token minted through the backend's create path
     (`scripts/canary-benchmark.py mint web`) fires through the VPS hub's
     route to 19427 and lands in `canary-selftest-v1-*` with the right
     source; then retire it;
   - from the LAN, the three ports are not open;
   - Arcane lists the stack and its sync is `success`.

## Rollback

```bash
docker service scale canarytokens_frontend=0 canarytokens_switchboard=0 \
  canarytokens_http-router=0 canarytokens_adapter=0
# on the homeserver:
docker start hp-canarytokens-redis-relay hp-canarytokens-switchboard \
  hp-canarytokens-adapter hp-canarytokens-frontend hp-canarytokens-http-router
```
