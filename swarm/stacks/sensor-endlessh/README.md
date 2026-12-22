# sensor-endlessh (#3593, phase 6)

> `stack.yml` is generated from `addons/endlessh/addon.yaml`, which also owns the image digest
> (#4112). Edit the manifest and run `scripts/apiary addon render`
> ([docs/addons/EXAMPLE.md](../../../docs/addons/EXAMPLE.md)).

The endlessh SSH tarpit `hp-endlessh` as a swarm stack pinned to the
homeserver (`node.labels.sensor == true`), publishing host port 19024/tcp
(container 2222) in `mode: host`; portbridge forwards public 2022 there. The
image is the GHCR build of the same source as the Compose service
(`arcane/home/honeypot-endlessh/endlessh-honeypot`), pinned by digest from the
`image-digests` manifest of Containers run 41249267202 (`main` 1bbdd955).

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".
