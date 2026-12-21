# backend-workers (#3592, #3587 phase E group 4)

The Compose project `honeypot-backend-workers` as a stack pinned to the
homeserver (`node.labels.sensor == true`):

| Service | Was | Writes |
|---|---|---|
| `worker` | `hp-apiary-worker` | alerts, rollups, attribution, correlation, threat intel, workbench reconcile |
| `importer` | `hp-apiary-worker-importer` | analysis results and capture side files into ES |
| `enrichment` | `hp-apiary-worker-enrichment` | `/opt/stacks/apiary/logs/enriched` (no network) |
| `payload-inventory` | `hp-apiary-worker-payload-inventory` | the payload inventory index |
| `cowrie-download-readable` | `hp-apiary-cowrie-download-readable` | chmod 0644 on Cowrie's `tmp*` downloads |
| `services-adapter` | `hp-services-adapter` | the unix socket in `services-adapter-socket` |

The backend image is the GHCR build pinned by digest; the backend API runs
the same image, so a new backend build is a digest bump here as well.
Elasticsearch is `elasticsearch:9200` on `apiary-es`, Filebeat's stats are
`filebeat:5066` on `elk_metrics`. Spool binds and named volumes are the same
host paths and volumes as in Compose. The Compose services stay in
`arcane/home/honeypot-backend-workers/compose.yml` behind the `legacy` profile
as the rollback.

## Secrets (once, from stdin, never on a command line)

On the homeserver:

```bash
f=/var/dockge/stacks/honeypot-backend-workers/.env
sudo sed -n 's/^WORKER_ES_PASSWORD=//p' $f | tr -d '\n' | docker secret create backend-workers_worker_es_password_v1 -
sudo sed -n 's/^IMPORTER_ES_PASSWORD=//p' $f | tr -d '\n' | docker secret create backend-workers_importer_es_password_v1 -
sudo sed -n 's/^PAYLOAD_INVENTORY_ES_PASSWORD=//p' $f | tr -d '\n' | docker secret create backend-workers_payload_inventory_es_password_v1 -
# the fleet's public addresses, comma-separated (#3790)
sudo sed -n 's/^HONEYPOT_SELF_IPS=//p' $f | tr -d '\n' | docker secret create backend-workers_self_ips_v1 -
```

To change one, create `_v2` the same way, bump the name in `stack.yml` and
deploy.

## Cutover

1. Record the newest document of each index the workers write and each
   worker's last log lines.
2. Stop the six Compose containers with `restart=no` (no dual-running
   workers, #1628):
   `docker update --restart=no <c> && docker stop <c>`.
3. `ops/swarm/stackctl.py ensure backend-workers`.
4. Prove: six tasks on `supermicro`, `healthy` where a healthcheck exists;
   each loop writes after the cutover (worker: rollups, correlation, alerts;
   importer: its state file and results; enrichment: new lines under
   `logs/enriched`; payload-inventory: its index); the backend's services page
   reads through the adapter socket.
5. Sync the Compose project `honeypot-backend-workers` so the live file
   carries the `legacy` profile.

## Rollback

```bash
for s in worker importer enrichment payload-inventory cowrie-download-readable services-adapter; do
  docker service scale backend-workers_$s=0
done
# on the homeserver:
for c in hp-apiary-worker hp-apiary-worker-importer hp-apiary-worker-enrichment \
  hp-apiary-worker-payload-inventory hp-apiary-cowrie-download-readable hp-services-adapter; do
  docker update --restart=unless-stopped $c && docker start $c
done
```
