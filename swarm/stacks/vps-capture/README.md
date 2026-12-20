# vps-capture (#3595, #3587 phase H step 1)

The VPS's passive capture sensors as a stack pinned to the edge node
(`node.labels.edge == true`): `zeek` (af_packet on the public interface) and
`huginn-sidecar` (passive fingerprints). Both join the external `host`
network with `NET_RAW`/`NET_ADMIN`, as their Compose services did. The
Compose services in `vps/docker-compose.yml` stay defined behind
`profiles: [legacy]` as the rollback.

The images are CI's GHCR builds of `vps/zeek` and `vps/huginn-sidecar`
(the Compose file built them locally). The VPS's own docker is not logged in
to GHCR; swarm tasks pull with the registry auth Arcane deploys with, as the
`edge-*` stacks do.

## Cutover

1. Baseline: `zeek-v1-*` and `huginn*` documents over the last 10 minutes,
   and the newest files under `/opt/stacks/apiary/logs/zeek` and `.../huginn`
   on the VPS.
2. Install the merged `vps/docker-compose.yml` on the VPS
   (`/root/vps/docker-compose.yml`, timestamped backup first; it is otherwise
   byte-identical to main). Do not run a plain `up`.
3. `docker stop hp-zeek hp-huginn-sidecar` on the VPS (kept as the rollback;
   one writer per log file).
4. `ops/swarm/stackctl.py ensure vps-capture`.
5. Prove: both tasks `healthy` on `vps`, the VPS log files grow again, and
   `zeek-v1-*` / `huginn*` ingest returns to the baseline rate.

## Rollback

```bash
docker service scale vps-capture_zeek=0 vps-capture_huginn-sidecar=0
# on the VPS:
docker start hp-zeek hp-huginn-sidecar
```
