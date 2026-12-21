# llm-worker (#3592, #3587 phase E group 3)

`hp-llm-worker` (captured-data deploy) as a stack pinned to the homeserver
(`node.labels.sensor == true`). It runs the GHCR build of `llm-worker/` by
digest, reaches Elasticsearch as `elasticsearch:9200` on `apiary-es` and Ollama
as `ollama` on `llm_ollama`, and reads the Cowrie downloads and the script
payloads read-only. Settings are the live `.env` values, written out in
`stack.yml`. As a swarm task it is retried after a boot that loses the overlay
race, which a Compose container was not (#4892).

The Compose service stays in `llm-worker/docker-compose.yml` behind the
`legacy` profile as the rollback. The canaries and the captured-data deploy now
need `--profile legacy` (or `COMPOSE_PROFILES=legacy`).

## Secret (once, from stdin, never on a command line)

```bash
sudo sed -n 's/^LLM_ES_PASSWORD=//p' /var/dockge/stacks/llm-worker/.env | tr -d '\n' | docker secret create llm-worker_es_password_v1 -
```

## Cutover

1. Record the newest `llm-analysis*` document and the worker's status line.
2. `docker update --restart=no hp-llm-worker && docker stop hp-llm-worker`
   (one worker per job queue and GPU slot).
3. `ops/swarm/stackctl.py ensure llm-worker`.
4. Prove: the task runs on `supermicro` and is `healthy`, its log shows the
   model digest check and Elasticsearch, and new analysis documents arrive.
5. Sync the Compose project `llm-worker` so the live file carries the `legacy`
   profile.

## Rollback

```bash
docker service scale llm-worker_llm-worker=0
# on the homeserver:
docker update --restart=unless-stopped hp-llm-worker && docker start hp-llm-worker
```
