# vps-traefik (#3595, #3587 phase H step 5)

The VPS's public reverse proxy as a stack pinned to the edge node
(`node.labels.edge == true`). It replaces the Compose services `traefik` and
`traefik-log-rotate` in `vps/docker-compose.yml`, which stay defined behind
`profiles: [legacy]` as the rollback.

| | Compose (before) | stack |
|---|---|---|
| ports | `80:80`, `443:443` | long syntax, `mode: host` (never the ingress mesh), `stop-first` |
| config | `./traefik/{traefik.yml,dynamic.yml,certs}` read-only | the same files, bind-mounted from `/root/vps/traefik` read-only |
| access log | `/opt/stacks/apiary/logs/traefik` | the same directory |
| networks | the `proxy` and `vps_oidc-*` bridges, plus seven overlays attached by `apiary-overlay-attach` | the seven overlays as external networks: `vps-edge_{proxy,dashboard,traefik-gw}`, `edge-{kibana,evebox,arkime,tanner}_front` |
| log rotation | `hp-traefik-log-rotate`, in Traefik's PID namespace | a loop in the task (rename at 32 MiB, then `kill -USR1 1`) |
| watchdog | `autoheal=true` | swarm replaces an unhealthy task |

Every upstream keeps the name `traefik/dynamic.yml` uses: the APIARY bridges
and gateways are aliases on the vps-edge and edge-* overlays, and the
non-APIARY socats answer on `vps-edge_proxy` under their container names
(`vps/apps/compose.yml`, below). `oidc-traefik` reaches the dashboard API as
`traefik:8081` on `vps-edge_traefik-gw`.

## Origin guard

A host-mode publish goes through the same `FORWARD -> DOCKER-USER` DNAT path as
the Compose publish, so `vps/cloudflare-origin-guard.sh` (`APIARY-CF-ORIGIN`,
`--ctstate DNAT` to 80/443) keeps every non-Cloudflare client off the origin.

## Config changes

`dynamic.yml` is watched; write it in place (`cat new > dynamic.yml`, never
`mv`), as `.github/workflows/deploy.yml` does, because the bind mount follows
the inode. `traefik.yml` and the certificates are read at start. After a change
to either, or when a hot reload leaves a stale TLS cache (the 421 case in
`dynamic.yml`), restart the task on the VPS:

```bash
docker service update --force vps-traefik_traefik
```

`stop-first`: 80/443 are closed for the few seconds the new task takes to
start.

### Never restart a task's container

Not with `docker restart`, and not with Arcane's container restart. Swarm does
not know the container comes back, so it starts a replacement at the same time.
With a host-mode port the replacements fail (`port is already allocated`) and
half-join their overlays. On 2026-12-21 that left one overlay's load-balancer
sandbox without a link, and the public dashboard answered 503 for 5.5 h (#4984,
#4998). Use `docker service update --force`, which stops the old task first.

## Non-APIARY socats: the Compose project `vps-apps`

The 12 socats for the sites and APIs on the homeserver that are not APIARY
(Xore: they stay Compose) are `vps/apps/compose.yml`, the Arcane project
`vps-apps` on the VPS agent. Its GitOps sync uses `redeployPolicy: never`, so a
sync only writes the files and the deploy is a separate step:

```bash
# through the Arcane API (key via stdin, never on the command line)
POST /api/agents/<vps agent>/gitops/syncs/<sync id>?action=sync
POST /api/agents/<vps agent>/projects/<project id>/deploy?action=redeploy
```

Their compose file names `vps-edge_proxy`, so dockerd cannot restore them at
boot before swarm is up. `apiary-overlay-attach` starts them once it is
(`start` lines in `ops/swarm/hosts/vps-overlay-attach.txt`).

## Cutover (2026-12-21)

1. Baseline: the status code of every Traefik host (APIARY and non-APIARY),
   the canarytoken catch-all and the default route, plus a non-Cloudflare
   request to 443, which must be dropped.
2. Install the merged `vps/docker-compose.yml` and
   `ops/swarm/hosts/vps-overlay-attach.txt` (timestamped backups) and restart
   `apiary-overlay-attach`.
3. `vps-apps`: create the sync (files only), rename the 12 old containers to
   `<name>-pre-3595`, stop them with `restart=no`, and deploy the project.
4. Traefik: stop `traefik` and `hp-traefik-log-rotate` and set `restart=no`,
   then `stackctl ensure vps-traefik`.
5. Probe again; it must match the baseline. The access log keeps growing, and
   Filebeat on the homeserver keeps shipping it.
6. Stop `autoheal` and `docker-socket-proxy` with `restart=no`.

## Rollback

```bash
# from the workstation
ops/swarm/stackctl.py pause vps-traefik
# on the VPS
docker update --restart=unless-stopped traefik hp-traefik-log-rotate
docker start traefik hp-traefik-log-rotate
systemctl restart apiary-overlay-attach   # re-attaches the seven overlays (connect lines)
```

The non-APIARY socats keep working for the Compose Traefik: they are on
`vps-edge_proxy`, which it joins. To go back to the old socat containers,
`docker compose -p vps-apps down` on the project, then rename each
`<name>-pre-3595` back and `docker start` it.
