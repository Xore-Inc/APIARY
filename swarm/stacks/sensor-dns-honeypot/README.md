# sensor-dns-honeypot (#3593, phase 6)

> `stack.yml` is generated from `addons/dns-honeypot/addon.yaml`, which also owns the image digest
> (#4112). Edit the manifest and run `scripts/apiary addon render`
> ([docs/addons/EXAMPLE.md](../../../docs/addons/EXAMPLE.md)).

The DNS reflection bait `hp-dns-honeypot` as a swarm stack pinned to the
homeserver (`node.labels.sensor == true`). Same image (GHCR, pinned by digest from
the `image-digests` manifest of the Containers run on main `40cb3fa6`) and the same
environment as the Compose service in `arcane/home/honeypot-dns-honeypot/compose.yml`.
That file stays as the rollback copy on the `legacy` profile.

## Port remap (decided 2026-11-30, Xore approved)

The LAN resolver (Technitium) holds port 53 on the homeserver LAN address, which blocks a host-mode
bind on 53. The stack publishes udp `19053` and the container keeps listening on 53,
so the sensor's own port and healthcheck are unchanged.

| service | public (VPS) | homeserver (new) | container |
|---|---|---|---|
| DNS | 53/udp | 19053/udp | 53 |

The VPS portbridge rule is `udp:53:10.8.0.2:19053` (no `:pp`, DNS has no PROXY
header). Source attribution: the backend join compares the logged port (53) with
the dialled port (19053) through `topology::portbridge_host_port` (EXPOSURE). The
backend change must be live before the cutover, or the join loses the source.

## Cutover

1. The backend with the EXPOSURE and `want_port` change is deployed (see the LOG entry).
2. `home-swarm-host-guard` and the WG allowlist have `udp 19053` (backups first).
3. `ops/swarm/stackctl.py ensure sensor-dns-honeypot --dry-run`, then `ensure` while the Compose copy still answers on 53.
4. Prove udp 19053 answers from the VPS (`10.8.0.2:19053`), then switch portbridge.
5. `docker stop hp-dns-honeypot` on the homeserver (the container is kept as the rollback copy).

## Rollback

```bash
ops/swarm/stackctl.py pause sensor-dns-honeypot   # scale to 0, GitOps gate closed
# on the homeserver:
docker start hp-dns-honeypot
# on the VPS: restore the RULES line from the backup, then recreate portbridge
```

`stackctl.py remove sensor-dns-honeypot --yes` deletes the stack and its sync once
the Compose service is serving again.
