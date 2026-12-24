# Dashboard session store (#3592, #3596)

The dashboard's memory-only Valkey (sessions and pending sign-ins) as a Swarm
stack, live since swarm phase 9 leg C (2026-11-20). One replica pinned to the
homeserver (`node.hostname == supermicro`), where the dashboard runs. No RDB, no AOF,
`maxmemory 128mb noeviction`. No published port (6379 is a decoy port that
portbridge forwards to 10.8.0.2) and no host mount.

## How the dashboard reaches it

The `dashboard` stack joins `dashboard-sessions_store` (10.200.34.0/24, internal,
encrypted, attachable) as an external network and connects to
`dashboard-sessions_valkey:6379`. Its session client reconnects by name, so a new
Valkey task needs no dashboard restart. Valkey uses `endpoint_mode: dnsrr`: no
VIP, so no IPVS idle cutoff (900 s) on the dashboard's long-lived connection.

A new task starts empty: every redeploy that replaces the task (an image
bump, a spec change) signs every user out once. Updates are stop-first, so
sessions never split across two stores.

## The password

The store answers only with a password, a random value in the Swarm secret
`dashboard-sessions_password_v1`. This stack and the `dashboard` stack read the
same secret (`OIDC_SESSION_REDIS_PASSWORD_FILE` there). It is made once, before the first
deploy, and never shown:

```bash
head -c 48 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | ops/swarm/stackctl.py secret create dashboard-sessions_password_v1
```

To rotate it, create `_v2`, name it in both stack files, merge, then deploy
`dashboard` and `dashboard-sessions` one after the other. Everyone signs in
again once. Letters and digits only: the value stands on one line of the
server's configuration.

The dashboard may start first: a store without a password accepts it all
the same. The other way round nobody can sign in until the dashboard
has the password.

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".

Back to the image without a password: roll back this stack; the dashboard
goes on with its password set and needs no change.

A restart of the store signs every user out once. Never `stackctl remove` this
stack (#3884); scale it to 0.

## History

From 2026-10-12 until leg C this stack ran unused on precision as BFF-split
preparation, on a non-attachable overlay `dashboard-sessions_session`
(10.200.4.0/24). Leg C re-pinned it rather than adding a second session store:
the digest and flags already matched, its Arcane sync existed, and #3870
expects the store to keep moving with the dashboard. The new overlay has a
new name because a deploy never changes an existing network; the old one was
removed by hand after the redeploy.

When the dashboard moves to its own host (#3870), the store moves with it.
