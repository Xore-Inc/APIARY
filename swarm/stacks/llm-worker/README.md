# llm-worker (#3592, #3587 phase E group 3)

`hp-llm-worker` (captured-data deploy) as a stack pinned to the homeserver
(`node.labels.sensor == true`). It runs the GHCR build of `llm-worker/` by
digest, reaches Elasticsearch as `elasticsearch:9200` on `apiary-es` and Ollama
as `ollama` on `llm_ollama`, and reads the Cowrie downloads and the script
payloads read-only. Settings are the live `.env` values, written out in
`stack.yml`. As a swarm task it is retried after a boot that loses the overlay
race, which a Compose container was not (#4892).

## Secret (once, from stdin, never on a command line)

```bash
sudo sed -n 's/^LLM_ES_PASSWORD=//p' /var/dockge/stacks/llm-worker/.env | tr -d '\n' | docker secret create llm-worker_es_password_v1 -
```

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".
