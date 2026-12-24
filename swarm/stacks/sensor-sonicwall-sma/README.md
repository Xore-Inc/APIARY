# sensor-sonicwall-sma (#3593, phase 6)

> `stack.yml` is generated from `addons/sonicwall-sma-honeypot/addon.yaml`, which also owns the image digest
> (#4112). Edit the manifest and run `scripts/apiary addon render`
> ([docs/addons/EXAMPLE.md](../../../docs/addons/EXAMPLE.md)).

The SonicWall SMA1000 decoy `hp-sonicwall-sma-honeypot` as a swarm stack
pinned to the homeserver (`node.labels.sensor == true`), publishing host port
8543/tcp (container 8443) in `mode: host`. From the VPS, portbridge forwards
public 8543 there with a PROXY header. The image is the GHCR build of the same
source as the Compose service
(`arcane/home/honeypot-sonicwall-sma/sonicwall-sma-honeypot`), pinned by
digest from the `image-digests` manifest of Containers run 41897572162
(`main` 63c9e6dd).

The decoy's AMC relay still calls api-honeypot at `10.8.0.2:18083`.
From the overlay that call leaves through `docker_gwbridge` and the published
port, the same way it left the Compose bridge.

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".
