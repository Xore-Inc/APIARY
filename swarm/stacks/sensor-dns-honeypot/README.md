# sensor-dns-honeypot (#3593, phase 6)

> `stack.yml` is generated from `addons/dns-honeypot/addon.yaml`, which also owns the image digest
> (#4112). Edit the manifest and run `scripts/apiary addon render`
> ([docs/addons/EXAMPLE.md](../../../docs/addons/EXAMPLE.md)).

The DNS reflection bait `hp-dns-honeypot` as a swarm stack pinned to the
homeserver (`node.labels.sensor == true`). Same image (GHCR, pinned by digest from
the `image-digests` manifest of the Containers run on main `40cb3fa6`) and the same
environment as under Compose before.

## Port remap (decided 2026-11-30, Xore approved)

The LAN resolver (Technitium) holds port 53 on the homeserver LAN address, which blocks a host-mode
bind on 53. The stack publishes udp `19053` and the container keeps listening on 53,
so the sensor's own port and healthcheck are unchanged.

| service | public (VPS) | homeserver (new) | container |
|---|---|---|---|
| DNS | 53/udp | 19053/udp | 53 |

The VPS portbridge rule is `udp:53:10.8.0.2:19053` (no `:pp`, DNS has no PROXY
header). Source attribution: the backend join compares the logged port (53) with
the dialled port (19053) through `topology::portbridge_host_port` (EXPOSURE).

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".
