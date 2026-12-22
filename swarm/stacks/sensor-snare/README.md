# sensor-snare (#3593, phase 6)

> `stack.yml` is generated from `addons/snare/addon.yaml`, which also owns the image digest
> (#4112). Edit the manifest and run `scripts/apiary addon render`
> ([docs/addons/EXAMPLE.md](../../../docs/addons/EXAMPLE.md)).

The web decoy `hp-snare` as a swarm stack pinned to the homeserver
(`node.labels.sensor == true`), publishing host port 19082/tcp (container
8080) in `mode: host`. The VPS reaches it through Traefik
(`www-portal`/`snare` hosts → `socat-hp-snare:8082` → `10.8.0.2:19082`).
The image is the GHCR build of `arcane/home/honeypot-tanner/snare`, pinned by
digest from the `image-digests` manifest of Containers run 42490632043
(`main` b38894a3); it bakes `PAGE_URL`, `TANNER=tanner` and `PORT=8080`, the
same values as the Compose build args.

Privilege gate (#3593 audit, 2026-11-08): Debian's stock setuid/setgid tools,
no file capability. Snare starts as root, removes its state files, and drops
to 65534 by `setuid()`/`setgid()`; it never execs a setuid tool. The stack
sets `no-new-privileges` per service, `read_only`, `cap_drop: ALL` plus the
measured SETUID and SETGID. It adds a TCP healthcheck on 8080 (Compose had
none).

## Tanner (option 1, Xore 2026-11-08)

Snare posts every request to `http://tanner:8090/event`. This stack owns the
attachable overlay `sensor-snare_decoy` (`10.200.29.0/24`). Since #4838 the
`tanner` service of the swarm stack `tanner` (swarm/stacks/tanner) joins it as
an external network and answers there as `tanner`. Tanner never calls snare.

Snare follows the tanner group's pause policy (`NEVER` in
`scripts/honeypot-pause.sh`), so the stack is labelled `apiary.pause: never`
and `stackctl pause` refuses it.

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".

The stack is `apiary.pause: never`, so `stackctl pause` refuses it.
