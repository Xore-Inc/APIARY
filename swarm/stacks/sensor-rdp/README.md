# sensor-rdp (#3593, phase 6)

> `stack.yml` is generated from `addons/rdp-honeypot/addon.yaml`, which also owns the image digest
> (#4112). Edit the manifest and run `scripts/apiary addon render`
> ([docs/addons/EXAMPLE.md](../../../docs/addons/EXAMPLE.md)).

The RDP decoy `hp-rdp-honeypot` as a swarm stack pinned to the homeserver
(`node.labels.sensor == true`), publishing host port 3389/tcp in `mode: host`.
From the VPS, portbridge forwards public 3389 there with a PROXY header. The
image is the GHCR build of `arcane/home/honeypot-rdp-honeypot/rdp-honeypot`,
pinned by digest from the `image-digests` manifest of Containers run
42420198997 (`main` 28edd73c). RDP to the libvirt guests is routed, never
DNATed, so the guard does not touch it (#3769).

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".
