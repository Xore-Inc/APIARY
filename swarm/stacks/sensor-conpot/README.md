# sensor-conpot (#3593, phase 6; #3587 phase A)

> `stack.yml` is generated from `addons/conpot/addon.yaml`, which also owns the image digest
> (#4112). Edit the manifest and run `scripts/apiary addon render`
> ([docs/addons/EXAMPLE.md](../../../docs/addons/EXAMPLE.md)).

The base Conpot persona `hp-conpot` (template `s7_200`) as a swarm stack pinned
to the homeserver (`node.labels.sensor == true`), publishing in `mode: host`
the same host ports Compose bound on `10.8.0.2`: 102, 502 and 44818/tcp, and
623, 47808 and 19161/udp (container 161). From the VPS, portbridge forwards
public 102/502/44818 there with a PROXY header (the image's gevent shim parses
it) and 161/623/47808 udp without one; the rules don't change. The image is the
GHCR build of the same source as the Compose service
(`arcane/home/honeypot-conpot/conpot`), pinned by digest from the
`image-digests` manifest of a `main` Containers run, like the five persona
stacks.

Since #3805 the guard drops only
DNATed flows, so listing these ports no longer touches container-to-container
traffic, and no other service on the homeserver binds them.

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".
