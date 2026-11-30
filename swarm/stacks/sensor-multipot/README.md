# sensor-multipot (#3593, phase 6)

The multi-protocol decoy `hp-multipot` as a swarm stack pinned to the homeserver
(`node.labels.sensor == true`). Same image (GHCR, pinned by digest from the
`image-digests` manifest of the Containers run on main `40cb3fa6`) and the same
environment as the Compose service in `arcane/home/honeypot-multipot/compose.yml`.
That file stays as the rollback copy on the `legacy` profile.

## Port remap (decided 2026-11-30, Xore approved)

Swarm host-mode ports bind every node address, so the homeserver ports that
collide with local listeners move. The VPS portbridge maps each public port to
the new homeserver port. Attackers see the same public ports. The container keeps
the ports the sensor expects, so events keep `honeypot.port` = the emulated port.

| service | public (VPS) | homeserver (new) | container |
|---|---|---|---|
| Elasticsearch decoy | 9200/tcp | 19200 | 9200 |
| PostgreSQL decoy | 5432/tcp | 19432 | 5432 |
| Redis decoy | 6379/tcp | 19379 | 6379 |
| VNC | 5900/tcp | 19590 | 5900 |
| Docker API | 2375/tcp | 19375 | 2375 |
| POP3 | 110/tcp | 19110 | 110 |
| IMAP | 143/tcp | 19143 | 143 |
| SOCKS | 1080/tcp | 19180 | 1080 |
| 2575/tcp | 2575 | 19257 | 2575 |
| 5555/tcp | 5555 | 19555 | 5555 |

All ten are `:pp` rules on the VPS (PROXY_PROTOCOL=1). The new ports are in
`ops/firewall/hosts/homeserver-swarm-host-ports.txt`, so
`home-swarm-host-guard.sh` drops NEW flows to them from anywhere except the VPS
hub on wg0. The same mapping is in `vps/docker-compose.yml` (RULES).

## Cutover

1. `home-swarm-host-guard` has the ten new ports in `/etc/apiary/homeserver-swarm-host-ports.txt` (backup first).
2. `ops/swarm/stackctl.py ensure sensor-multipot --dry-run`, then `ensure` (creation deploys) while the Compose copy still answers on the old ports.
3. Prove the new ports answer from the VPS (`10.8.0.2:<new>`), then switch portbridge.
4. `docker stop hp-multipot` on the homeserver (the container is kept, as the rollback copy).

## Rollback

```bash
ops/swarm/stackctl.py pause sensor-multipot   # scale to 0, GitOps gate closed
# on the homeserver:
docker start hp-multipot
# on the VPS: restore the RULES line from the backup, then recreate portbridge
```

`stackctl.py remove sensor-multipot --yes` deletes the stack and its sync once
the Compose service is serving again.
