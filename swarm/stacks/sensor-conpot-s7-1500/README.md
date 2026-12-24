# sensor-conpot-s7-1500 (#3593, phase 6)

> `stack.yml` is generated from `addons/conpot-s7-1500/addon.yaml`, which also owns the image digest
> (#4112). Edit the manifest and run `scripts/apiary addon render`
> ([docs/addons/EXAMPLE.md](../../../docs/addons/EXAMPLE.md)).

The Conpot Siemens S7-1500 persona `hp-conpot-s7-1500` as a swarm stack pinned
to the homeserver (`node.labels.sensor == true`), publishing host port(s)
2102/2502/tcp in `mode: host`. From the VPS, portbridge forwards public 2102/2502
there with a PROXY header. The image is the GHCR build of the same source as
the Compose service (`arcane/home/honeypot-conpot/conpot`), pinned by digest
from the `image-digests` manifest of Containers run 42260963789 (`main`
cba48317). The base `hp-conpot` runs as the `sensor-conpot` stack (#3593, #3587 phase A).

`/usr/bin/python3.12` in the image has the file capability
`cap_net_bind_service=ep`. Xore accepted it on 2026-11-06: the task's bounding
set is `NET_BIND_SERVICE` only, so exec cannot gain more than the service is
granted.

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".
