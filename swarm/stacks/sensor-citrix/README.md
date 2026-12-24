# sensor-citrix (#3593, phase 6)

> `stack.yml` is generated from `addons/citrix-honeypot/addon.yaml`, which also owns the image digest
> (#4112). Edit the manifest and run `scripts/apiary addon render`
> ([docs/addons/EXAMPLE.md](../../../docs/addons/EXAMPLE.md)).

The Citrix ADC / NetScaler Gateway decoy `hp-citrix-honeypot` as a swarm stack
pinned to the homeserver (`node.labels.sensor == true`). It publishes host
port 443/tcp in `mode: host` (container 443). From the VPS, portbridge forwards
public 4443 to `10.8.0.2:443` with a PROXY header, as before.

The image is the GHCR build of the same source as the Compose service
(`arcane/home/honeypot-citrix-honeypot/citrix-honeypot`), pinned by digest from
the `image-digests` manifest of Containers run 46406383429 (`main` 2c89a92a).

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".
