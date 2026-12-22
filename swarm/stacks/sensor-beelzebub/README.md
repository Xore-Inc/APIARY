# sensor-beelzebub (#3593, phase 6)

> `stack.yml` is generated from `addons/beelzebub/addon.yaml`, which also owns the image digest
> (#4112). Edit the manifest and run `scripts/apiary addon render`
> ([docs/addons/EXAMPLE.md](../../../docs/addons/EXAMPLE.md)).

The adaptive SSH, LDAP and HTTP decoy `hp-beelzebub` as a swarm stack pinned to
the homeserver (`node.labels.sensor == true`). Same image (GHCR, pinned by digest
from the `image-digests` manifest of the Containers run on main `40cb3fa6`) and
the same environment as the Compose service in
`arcane/home/honeypot-beelzebub/compose.yml`. That file stays as the rollback copy
on the `legacy` profile.

## Port remap (decided 2026-11-30, Xore approved)

CAPE holds `127.0.0.1:8000`, and a wildcard host-mode bind cannot share the
port, so every beelzebub port moves. The VPS portbridge maps each public port to
the new homeserver port. The container keeps the ports its configuration binds.

| service | public (VPS) | homeserver (new) | container |
|---|---|---|---|
| SSH | 2200/tcp | 19220 | 2200 |
| LDAP | 389/tcp | 19389 | 389 |
| HTTP | 8000/tcp | 19800 | 8000 |
| HTTP (health port) | 8880/tcp | 19880 | 8880 |

These four are plain rules on the VPS (no `:pp`): beelzebub cannot parse the
PROXY header. Source attribution stays on the via_port join. The new ports are
in `ops/firewall/hosts/homeserver-swarm-host-ports.txt`. The same mapping is in
`vps/docker-compose.yml` (RULES).

## Cutover

1. `home-swarm-host-guard` has the four new ports in `/etc/apiary/homeserver-swarm-host-ports.txt` (backup first).
2. `ops/swarm/stackctl.py ensure sensor-beelzebub --dry-run`, then `ensure` (creation deploys) while the Compose copy still answers on the old ports.
3. Prove the new ports answer from the VPS (`10.8.0.2:<new>`), then switch portbridge.
4. `docker stop hp-beelzebub` on the homeserver (the container is kept, as the rollback copy).

## Rollback

```bash
ops/swarm/stackctl.py pause sensor-beelzebub   # scale to 0, GitOps gate closed
# on the homeserver:
docker start hp-beelzebub
# on the VPS: restore the RULES line from the backup, then recreate portbridge
```

`stackctl.py remove sensor-beelzebub --yes` deletes the stack and its sync once
the Compose service is serving again.
