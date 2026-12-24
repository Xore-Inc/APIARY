# sensor-hellpot (#3593, phase 6)

> `stack.yml` is generated from `addons/hellpot/addon.yaml`, which also owns the image digest
> (#4112). Edit the manifest and run `scripts/apiary addon render`
> ([docs/addons/EXAMPLE.md](../../../docs/addons/EXAMPLE.md)).

The HTTP tarpit `hp-hellpot` as a swarm stack pinned to the homeserver
(`node.labels.sensor == true`), publishing host ports 8080/tcp and 8090/tcp in
`mode: host`. From the VPS, portbridge forwards public 8080 to 8080 (no PROXY
header: HellPot has none, and ip-enrichment-worker joins on portbridge's
connection log via the tunnel peer's source port), and Traefik reaches the
second listener 8090 through `socat-hp-hellpot` (#1908). The image is the GHCR
build of `arcane/home/honeypot-hellpot/hellpot`, pinned by digest from the
`image-digests` manifest of Containers run 42420198997 (`main` 28edd73c).

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".
