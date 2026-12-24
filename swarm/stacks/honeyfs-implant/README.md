# honeyfs-implant (#3593, phase 6; #3587 phase B)

`hp-honeyfs-implant` as a swarm stack pinned to the homeserver
(`node.labels.sensor == true`), publishing 19428/tcp in `mode: host`. The
backend calls it as `HONEYFS_IMPLANT_URL=http://10.8.0.2:19428` to plant
dashboard-created credentials into cowrie's live honeyfs; the implant then
sets `.implant-pending` in cowrie's `var/lib/cowrie`, which fails cowrie's
healthcheck so a fresh `sensor-cowrie` task re-merges honeyfs. The two share
the host directories `/opt/stacks/apiary/state/honeyfs/cowrie` and
`/opt/stacks/apiary/logs/cowrie/lib-cowrie` and nothing else.

The image is the GHCR build of `arcane/home/honeypot-cowrie/honeyfs-implant`,
pinned by digest from the `image-digests` manifest of a `main` Containers run.
No token is configured (as on the Compose service before the move); the guard
keeps 19428 to the WireGuard hub and local Docker bridges.

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".
