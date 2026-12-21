# cape-mongo: CAPE's MongoDB on the homeserver (#3587)

Part of epic #3587. One service, `mongo`, pinned to the homeserver
(`node.hostname == supermicro`). It replaces the Compose project `cape`
(`sandbox/cape/compose.yml`, installed as
`/usr/local/libexec/honeypot-cape/mongo.compose.yml`, container
`cape-cape-mongo-1`).

| Service | Image (GHCR, by digest) | Host port | Used by |
|---|---|---|---|
| `mongo` | `base-mongo:9.0` (#4840) | 127.0.0.1:27018 (container 27017) | CAPE on the host: `cape-processor` (reporting `[mongodb]`), `cape-web` |

CAPE itself is not in Docker (`docs/sandbox/cape/IMPLEMENTATION_PLAN.md`). Its
per-run gateways (`honeypot-cape-inetsim`, DHCP) stay Compose under the
per-run sandbox exception.

## Loopback-only port

Compose bound `127.0.0.1:27018`. A swarm port cannot be bound to one address,
so 27018 is host-mode and listed in
`ops/firewall/hosts/homeserver-swarm-loopback-ports.txt`. `home-swarm-host-guard`
drops every NEW flow that Docker's publish DNAT rewrote (LAN, fibre and
WireGuard tunnels, the VPS hub, local containers using a host address), and
every IPv6 flow that does not arrive on `lo` (#4977). Host processes connect to
`127.0.0.1:27018` through `docker-proxy`.

27017 is not used: a honeypot sensor publishes it on this host (#4049).

## Volume

`cape_cape-mongo-data` (`/data/db`) is the Compose volume, declared `external`,
so the stack never creates or removes it. `sandbox/cape/install-host.sh`
creates it on a fresh host. `/data/configdb` is an anonymous volume (unused:
mongod runs without a config server).

## Deploy, rollback

From the admin workstation, through Arcane:

```sh
ops/swarm/stackctl.py ensure cape-mongo     # first time: creates the GitOps sync
ops/swarm/stackctl.py deploy cape-mongo     # after a digest bump
ops/swarm/stackctl.py status cape-mongo
```

`apiary.pause: never`: a CAPE run processed while MongoDB is down loses its
MongoDB report, and the web views fail.

**Rollback to Compose.** The cutover left `cape-cape-mongo-1` stopped with
`restart=no` (listed on #3956). To roll back, scale the service to 0 through
Arcane (or `docker service scale cape-mongo_mongo=0` on a manager) to free the
port, then run `docker start cape-cape-mongo-1` on the homeserver. The Compose
service is behind the `legacy` profile, so a plain `up` starts nothing.
