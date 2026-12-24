# sensor-http (#3593, phase 6)

> `stack.yml` is generated from `addons/http-honeypot/addon.yaml`, which also owns the image digest
> (#4112). Edit the manifest and run `scripts/apiary addon render`
> ([docs/addons/EXAMPLE.md](../../../docs/addons/EXAMPLE.md)).

The web decoy `hp-http` (`http-honeypot`) as a swarm stack pinned to the
homeserver (`node.labels.sensor == true`), publishing host port 19081/tcp
(container 8080) in `mode: host`. From the VPS, portbridge forwards public
8081 there with a PROXY header, and Traefik reaches it through
`socat-hp-http`. The image is the GHCR build of the same source as the
Compose service (`arcane/home/honeypot-http/http-honeypot`), pinned by digest
from the `image-digests` manifest of Containers run 46648028479 (`main`
3d3cbf94, the int-narrowing and CR/LF header fixes of #4215/#4217). The
`sensor-api-honeypot` stack runs the same image and is pinned to the same
digest; bump both together.

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".
