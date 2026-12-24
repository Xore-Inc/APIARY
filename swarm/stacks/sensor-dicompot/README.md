# sensor-dicompot (#3593, phase 6)

> `stack.yml` is generated from `addons/dicompot/addon.yaml`, which also owns the image digest
> (#4112). Edit the manifest and run `scripts/apiary addon render`
> ([docs/addons/EXAMPLE.md](../../../docs/addons/EXAMPLE.md)).

The DICOM decoy `hp-dicompot` as a swarm stack pinned to the homeserver
(`node.labels.sensor == true`), publishing 11112/tcp in `mode: host`. The
image is the GHCR build of the same source as the Compose service
(`arcane/home/honeypot-dicompot/dicompot`), pinned by digest from the
`image-digests` manifest of Containers run 41194988399 (`main` e338aed0).

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".
