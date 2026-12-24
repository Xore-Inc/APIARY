# sensor-sentrypeer (#3593, phase 6)

> `stack.yml` is generated from `addons/sentrypeer/addon.yaml`, which also owns the image digest
> (#4112). Edit the manifest and run `scripts/apiary addon render`
> ([docs/addons/EXAMPLE.md](../../../docs/addons/EXAMPLE.md)).

The SIP and VoIP honeypot `hp-sentrypeer` (SentryPeer) as a swarm stack pinned
to the homeserver (`node.labels.sensor == true`). It publishes host port
5070 on both tcp and udp in `mode: host` (container 5060; SentryPeer's
listener is hardcoded to 5060). From the VPS, portbridge forwards public 5070
tcp and udp to `10.8.0.2:5070`, without a PROXY header (SIP has none).

The image is the GHCR build of the same source as the Compose service
(`arcane/home/honeypot-sentrypeer/sentrypeer`), pinned by digest from the
`image-digests` manifest of Containers run 46406383429 (`main` 2c89a92a). The
SIP database is the existing Compose volume `honeypot-sentrypeer_sentrypeer-db`,
referenced as external, so the history carries over.

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".
