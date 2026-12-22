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
| `tanner_sandbox` | `10.200.47.0/24`, internal, attachable | tanner and the Compose `hp-tanner-docker` (alias `tanner_docker`) |
| `sensor-snare_decoy` (external) | `10.200.29.0/24` | snare, tanner (answers as `tanner`) |
| `tanner-redis_store` (external) | `10.200.36.0/24` | the tanner-redis stack (alias `tanner_redis`), tanner, tanner_api, tanner_web |

`config.yaml` is the swarm config `tanner_config_vN` from
`configs/config.yaml`. Keep it equal to
`arcane/home/honeypot-tanner/tanner/tanner/config.yaml` (the legacy rollback
copy binds that one), and bump `N` when it changes.

**What stays Compose:** `tanner_docker` (`hp-tanner-docker`), the disposable
nested Docker daemon the Docker-backed emulators use. It is `privileged`,
which Swarm can't express. It stays the one running service of the Arcane
project `honeypot-tanner`, whose sync is files-only (`redeployPolicy: never`,
#3891), and is deployed with an explicit Arcane deploy of that project. It
joins `tanner_sandbox` from its compose file;
`apiary-overlay-attach` starts it if dockerd's own start fails before the swarm
is up (#3837, #4892).

The other Compose services (`tanner`, `tanner_api`, `tanner_web`,
`tanner_phpox`, `tanner_redis_relay`) are `legacy` rollback copies: a plain
`up` doesn't start them.

## Cutover

1. `home-swarm-host-guard` is active with `tcp 19091` in
   `/etc/apiary/homeserver-swarm-host-ports.txt` (install the list from `main`,
   backup first, `systemctl restart home-swarm-host-guard`). The Compose
   `hp-tanner-web` binds `10.8.0.2:19091`, so it must stop before the stack task
   can publish.
2. `ops/swarm/stackctl.py deploy tanner-redis` (adds the `tanner_redis` alias;
   a stop-first restart of the cache, which holds nothing durable).
3. Arcane sync of `honeypot-tanner` (files only; the container ids don't
   change).
4. `docker stop hp-tanner hp-tanner-web hp-tanner-api hp-tanner-phpox` (kept
   as the rollback). Snare's posts fail from here until the stack's `tanner`
   is up: run step 5 right away.
5. `ops/swarm/stackctl.py ensure tanner` (creates the config, the overlays and
   the services).
6. Arcane build + deploy of `honeypot-tanner` (`up`): recreates
   `hp-tanner-docker`, now also on `tanner_sandbox`; nothing else starts.
   (It stays a local build: the GHCR `honeypot-tanner-sandbox` package is not
   readable by the base-image gate or the host's own pulls.)
7. `docker stop hp-tanner-redis-relay` (kept as a rollback copy) and the
   `apiary-overlay-attach` list from `main`.
8. Prove:
   - four tasks run on `supermicro`, `healthy`;
   - from the `tanner` task, `tanner_redis`, `tanner_phpox` and
     `tanner_docker` resolve and answer;
   - a snare request through the VPS is analysed by tanner (a new session in
     the tanner log and in `honeypot-v2`, same field paths as before);
   - `tanner_web` answers through `edge-tanner`;
   - from the LAN, `nmap -Pn -p 19091` against the homeserver LAN address is
     `filtered`.

## Rollback

```bash
# The group is `apiary.pause: never`, so stackctl pause refuses it: scale the
# four services to 0 (Arcane's service scale, or `docker service scale
# tanner_tanner=0 tanner_tanner_web=0 tanner_tanner_api=0 tanner_tanner_phpox=0`
# on a manager), then on the homeserver:
docker start hp-tanner-redis-relay hp-tanner-phpox hp-tanner-api hp-tanner-web hp-tanner
```

The legacy containers keep their networks (`tanner_local`, `sensor-snare_decoy`,
`phpox_net`) and reach `hp-tanner-docker` on `tanner_local`.
