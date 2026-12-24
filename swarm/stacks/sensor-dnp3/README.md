# sensor-dnp3 (#3593, phase 6)

> `stack.yml` is generated from `addons/dnp3/addon.yaml`, which also owns the image digest
> (#4112). Edit the manifest and run `scripts/apiary addon render`
> ([docs/addons/EXAMPLE.md](../../../docs/addons/EXAMPLE.md)).

The DNP3 decoy `hp-dnp3` as a swarm stack pinned to the homeserver
(`node.labels.sensor == true`), publishing 20000/tcp in `mode: host`. The
image is the GHCR build of the same source as the Compose service
(`arcane/home/honeypot-dnp3/dnp3-honeypot`), pinned by digest from the
`image-digests` manifest of Containers run 41249267202 (`main` 1bbdd955).

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".
