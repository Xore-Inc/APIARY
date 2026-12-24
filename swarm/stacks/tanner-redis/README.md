# Tanner Redis (#3596)

Tanner's Redis cache as a Swarm stack, live since swarm phase 9 leg C
(2026-11-20). One replica pinned to the homeserver, no volume: a pure LRU
cache (`save ""`, `appendonly no`, `maxmemory 64mb allkeys-lru`). A new task
starts empty, like a restart of the Compose one did.

- **Image and config:** the upstream base of the Compose build
  (`arcane/home/honeypot-tanner/tanner/redis/Dockerfile`, same digest), run as
  `redis` with that build's `redis.conf` as flags. Nothing is built for the
  swarm. `scripts/tests/test_3596_valkey_stores.py` fails if the flags and
  `redis.conf` drift apart.
- **Network:** overlay `tanner-redis_store` (10.200.36.0/24, internal,
  encrypted, attachable), `endpoint_mode: dnsrr`. Never a published port: 6379
  is a decoy port that portbridge forwards to 10.8.0.2.

## How tanner reaches it

The `tanner` stack (#4838) joins `tanner-redis_store` as an external network,
where this service answers as `tanner_redis`, the name in
`swarm/stacks/tanner/configs/config.yaml`.

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".

Never `stackctl remove` this stack (#3884); scale it to 0.
