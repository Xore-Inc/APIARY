# sensor-mailoney (#3593, phase 6)

> `stack.yml` is generated from `addons/mailoney/addon.yaml`, which also owns the image digest
> (#4112). Edit the manifest and run `scripts/apiary addon render`
> ([docs/addons/EXAMPLE.md](../../../docs/addons/EXAMPLE.md)).

The decoy `hp-mailoney` as a swarm stack pinned to the homeserver
(`node.labels.sensor == true`), publishing host port 25/tcp in `mode: host`.
The image is the GHCR build of `arcane/home/honeypot-mailoney/mailoney`, pinned by digest from the
`image-digests` manifest of Containers run 42486586288 (`main` 55615661).

Privilege gate (#3593 audit, 2026-11-08): the image keeps Debian's stock
setuid/setgid tools (`su`, `passwd`, `mount`, `chfn`, ...) and has no file
capability (`getcap -r` on the exported image). The running service never
execs them: the service runs with
`no-new-privileges`, which makes them inert, and works. The stack sets
`security_opt: [no-new-privileges:true]` per service (Arcane's stack deploy
carries it into the service spec), with `cap_drop: ALL`, `read_only` and the
image's non-root user.

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".
