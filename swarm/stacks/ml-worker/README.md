# ml-worker (#3592, #3587 phase E group 1)

`hp-ml-worker` from the Compose project `ml-worker` as a stack pinned to the
homeserver (`node.labels.sensor == true`). It runs the GHCR build of
`ml-worker/` by digest and reaches Elasticsearch as `elasticsearch:9200` on the
`apiary-es` overlay. The model volume `ml-worker_ml-models` is reused in place.
The Compose service stays in `ml-worker/docker-compose.yml` behind the `legacy`
profile as the rollback.

## Secrets (once, from stdin, never on a command line)

On the homeserver:

```bash
# the ES password of apiary-ml-worker (ML_ES_PASSWORD in the Compose .env)
sudo sed -n 's/^ML_ES_PASSWORD=//p' /var/dockge/stacks/ml-worker/.env | tr -d '\n' | docker secret create ml-worker_es_password_v1 -
# the public address(es), comma-separated CIDRs (ML_HOME_NET in the same .env)
sudo sed -n 's/^ML_HOME_NET=//p' /var/dockge/stacks/ml-worker/.env | tr -d '\n' | docker secret create ml-worker_home_net_v1 -
```

To change one, create `_v2` the same way, bump the name in `stack.yml` and deploy.

## Cutover

1. Record the newest `ml-anomalies*` document time and the worker's last log
   lines.
2. `docker update --restart=no hp-ml-worker && docker stop hp-ml-worker` (one
   writer on the model volume).
3. `ops/swarm/stackctl.py ensure ml-worker`.
4. Prove: the task runs on `supermicro` and is `healthy`, its log shows
   Elasticsearch reached with the models loaded, and new scored documents
   arrive after the cutover.
5. Sync the Compose project `ml-worker` so the live file carries the `legacy`
   profile.

## Rollback

```bash
docker service scale ml-worker_ml-worker=0
# on the homeserver:
docker update --restart=unless-stopped hp-ml-worker && docker start hp-ml-worker
```
