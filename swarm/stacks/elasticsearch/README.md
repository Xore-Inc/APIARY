# Elasticsearch (#3596)

The single Elasticsearch node as a Swarm stack (swarm phase 9 leg D), pinned to
the homeserver. Same image digest, environment and limits as the Compose service
it replaces (`arcane/home/honeypot-elk`, `hp-elasticsearch`): single-node, 6g
heap locked in RAM, 16 CPU / 20G (#3913, raised from 8 CPU / 12G; the heap stays
6g, the extra memory is page cache). Since #3981 it runs with security and TLS
on HTTP and transport: CA, users, roles and the staged rollout are in
[docs/elasticsearch-security.md](../../../docs/elasticsearch-security.md).

- **Data:** the Compose volume `honeypot-elk_es-data` (~138 GB), reused in
  place as an external volume, never copied.
- **One node per data path:** ES holds `node.lock`. The stack landed with
  `replicas: 0`. Updates and rollbacks are stop-first.
- **Memlock:** `ulimits.memlock -1`, `cap_add: [IPC_LOCK]`,
  `bootstrap.memory_lock=true`. A single-node ES starts even when the lock
  fails, so check `GET _nodes?filter_path=**.mlockall` (`true`) and `VmLck`
  (~10 GB on the java process) after every deploy.
- **Stopping:** `stop_grace_period: 120s` (#2339). Phase 9 gate G1 showed that
  Arcane carries both this and `ulimits` into the service spec.
- **Network:** only the D2 overlay `apiary-es` (10.200.101.0/24, internal,
  encrypted, attachable, created by hand, #3582), alias `elasticsearch`,
  `endpoint_mode: dnsrr`. **No published port:** portbridge forwards the public
  9200 to 10.8.0.2 for the decoy.
- **Snapshots:** the fs repository `honeypot-fs` is the bind
  `/opt/stacks/apiary/state/elasticsearch-snapshots` at `/snapshots`, as before.

## How consumers reach it

- **Swarm** (the kibana stack, later backend-api): `https://elasticsearch:9200`
  on `apiary-es`, verified against the APIARY CA (#3981).
- **Everything else** joins `apiary-es` (attachable) itself and uses
  `https://elasticsearch:9200`, each with its own user and the APIARY CA
  (#3981). That covers the stacks, the honeypot-init one-shots, and the host
  tools' throwaway containers: the feed, Sigma and reputation timers, sensor
  freshness, the operator-state backup, the gpu-queue clients and the
  doc-count watch. `es-security-provision.py` runs itself in such a container.
- **Gone (#4892, #3956):** the relay `hp-elasticsearch-shim` on `:9243`.

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".

Only within what Elasticsearch allows: an index written by a newer version can't
be opened by an older one. If the data path is damaged, restore from a snapshot
in the `honeypot-fs` repository. Never `stackctl remove` this stack (#3884);
scale it to 0.
