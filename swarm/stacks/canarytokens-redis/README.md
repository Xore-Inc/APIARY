# Canarytokens Redis (#3596)

The canarytokens platform's Redis (tokens, drops, alert history) as a Swarm
stack, live since swarm phase 9 leg C (2026-11-20). One replica pinned to the
homeserver. Same image digest and flags as the Compose Redis it replaced:
`--appendonly yes --save 60 1`, no password, protected mode off.

- **Data:** the Compose volume `honeypot-canarytokens_canarytokens-redis-data`
  (AOF in `appendonlydir/` plus `dump.rdb`), reused in place as an external
  volume. `analysis/backup-honeypot.sh` and `scripts/backup-essentials.sh` back
  it up by volume name, so nothing changes there.
- **One writer:** two Redis on one AOF directory corrupt it. The stack landed
  with `replicas: 0`, and updates and rollbacks are stop-first.
- **Network:** overlay `canarytokens-redis_store` (10.200.35.0/24, internal,
  encrypted, attachable), `endpoint_mode: dnsrr`. Never a published port: 6379
  is a decoy port that portbridge forwards to 10.8.0.2.

## How canarytokens reaches it

The frontend, switchboard and http-router of the `canarytokens` stack (#4839)
join `canarytokens-redis_store` as an external network and call the store
`canarytokens-redis_redis`.

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".

Never `stackctl remove` this stack (#3884); scale it to 0.
