# sensor-api-honeypot (#3593, phase 6)

> `stack.yml` is generated from `addons/api-honeypot/addon.yaml`, which also owns the image digest
> (#4112). Edit the manifest and run `scripts/apiary addon render`
> ([docs/addons/EXAMPLE.md](../../../docs/addons/EXAMPLE.md)).

The API/cloud decoy `hp-api-honeypot` as a swarm stack pinned to the
homeserver (`node.labels.sensor == true`), publishing host port 18083/tcp
(container 8080) in `mode: host`. From the VPS, portbridge forwards public 8888
there with a PROXY header. The image is the same GHCR build as `sensor-http`
(`arcane/home/honeypot-http/http-honeypot`, digest `a44e608b…`), so both decoys
run one artifact. `http-honeypot` already runs as `sensor-http`.

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".
