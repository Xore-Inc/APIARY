# honeyfs-implant (#3593, phase 6; #3587 phase B)

`hp-honeyfs-implant` as a swarm stack pinned to the homeserver
(`node.labels.sensor == true`), publishing 19428/tcp in `mode: host`. The
backend calls it as `HONEYFS_IMPLANT_URL=http://10.8.0.2:19428` to plant
dashboard-created credentials into cowrie's live honeyfs; the implant then
sets `.implant-pending` in cowrie's `var/lib/cowrie`, which fails cowrie's
healthcheck so a fresh `sensor-cowrie` task re-merges honeyfs. The two share
the host directories `/opt/stacks/apiary/state/honeyfs/cowrie` and
`/opt/stacks/apiary/logs/cowrie/lib-cowrie` and nothing else.

The image is the GHCR build of `arcane/home/honeypot-cowrie/honeyfs-implant`,
pinned by digest from the `image-digests` manifest of a `main` Containers run.
No token is configured (as on the Compose service before the move); the guard
keeps 19428 to the WireGuard hub and local Docker bridges.

With the implant gone from the Compose project, both of its services carry
`profiles: ["legacy"]`: `hp-cowrie` and `hp-honeyfs-implant` are rollback
copies, and a plain `up` of `honeypot-cowrie` starts nothing, so a sync or
redeploy can't start anything next to the stacks. That removes one reason for
the old "never sync honeypot-cowrie through Arcane" workaround. The other
reason, #3891, is fixed by Arcane v3.4's `redeployPolicy: never` (#4838): the
`honeypot-cowrie` sync only writes files, and a deploy is a separate Arcane
call. The project is synced through Arcane like every other one, and the two
copies are dropped from the compose file after the stacks are proven.

## Cutover

1. `home-swarm-host-guard` is active with `tcp 19428` in
   `/etc/apiary/homeserver-swarm-host-ports.txt` (install the list from `main`,
   backup first, `systemctl restart home-swarm-host-guard` under a rollback
   timer).
2. The `honeypot-cowrie` sync is set to `redeployPolicy: never`
   (`PATCH /agents/0/gitops/syncs/{id}`), then synced from `main` through
   Arcane: files only, the container ids before and after are identical.
3. `docker stop hp-honeyfs-implant` on the homeserver (kept as the rollback).
4. `ops/swarm/stackctl.py ensure honeyfs-implant` (creation deploys).
5. Prove:
   - the task runs on `supermicro`, `healthy`;
   - from the backend container, `GET http://10.8.0.2:19428/healthz` answers
     200;
   - a test credential provisioned and deleted through the backend
     (`POST /api/v1/credentials`, then delete) lands in and leaves the honeyfs
     directory, `.implant-pending` appears, and `sensor-cowrie` gets a fresh
     healthy task;
   - cowrie events keep arriving in `honeypot-v2` (`honeypot.sensor: cowrie`);
   - from the LAN, `nmap -Pn -p 19428` against the homeserver LAN address is
     `filtered`.

## Rollback

```bash
ops/swarm/stackctl.py pause honeyfs-implant   # scale to 0, GitOps gate closed
# on the homeserver:
docker start hp-honeyfs-implant
```
