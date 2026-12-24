# tanner (#4838, #3587 phase F)

> `stack.yml` is generated from `addons/tanner/addon.yaml`, which also owns the image digest
> (#4112). Edit the manifest and run `scripts/apiary addon render`
> ([docs/addons/EXAMPLE.md](../../../docs/addons/EXAMPLE.md)).

The TANNER group as a swarm stack pinned to the homeserver
(`node.labels.sensor == true`): `tanner` (the analysis server snare posts every
request to), `tanner_api`, `tanner_web` (19091 in `mode: host`, behind the VPS
`edge-tanner` socat) and `tanner_phpox` (the PHP sandbox). Images are the GHCR
builds of `arcane/home/honeypot-tanner/tanner/{tanner,phpox}`, pinned by digest
from the `image-digests` manifest of a `main` Containers run.

| Overlay | Subnet | Members |
|---|---|---|
| `tanner_local` | `10.200.45.0/24` | tanner, tanner_api, tanner_web (outbound for the rfi emulator, #540) |
| `tanner_phpox` | `10.200.46.0/24`, internal | tanner, tanner_phpox (#4629) |
| `sensor-snare_decoy` (external) | `10.200.29.0/24` | snare, tanner (answers as `tanner`) |
| `tanner-redis_store` (external) | `10.200.36.0/24` | the tanner-redis stack (alias `tanner_redis`), tanner, tanner_api, tanner_web |

`config.yaml` is the swarm config `tanner_config_vN` from
`configs/config.yaml`. Keep it equal to
`arcane/home/honeypot-tanner/tanner/tanner/config.yaml` (the image build's copy), and bump `N` when it changes.

The containers of the Docker-backed emulators run in a small VM on the same host
([`ops/emulator-vm`](../../../ops/emulator-vm/README.md)); `tanner` mounts the
directory with its engine socket. Install the VM before the stack.

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".

The group is `apiary.pause: never`, so `stackctl pause` refuses it.
