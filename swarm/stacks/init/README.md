# init (#4806, #3587 phase D step 3)

The two long-running updaters of the Compose project `honeypot-init` as a
stack pinned to the homeserver (`node.hostname == supermicro`).

| Service | Writes |
|---|---|
| `geoipupdate` | the GeoLite2 `.mmdb` files, daily |
| `threat-cidrs-refresh` | the threat-intel CIDR lists, daily |

The project's bootstrap one-shots (persona-apply, log-init,
elasticsearch-setup, honeypot-kibana-setup, arkime-init, snare-clone) and its
`init-complete` sentinel stay Compose services. Swarm `replicated-job`
services re-run forever on this cluster (#4910): the first deploy of this stack
with them as jobs ran them hundreds of times in four minutes. They move here
only once a bare busybox job completes exactly once.
`scripts/tests/test_4806_init_stack.py` fails on any job in `swarm/stacks/`.

## Secrets (once, from stdin)

Each value comes from the Compose project's `.env` on the homeserver and is
piped into `stackctl secret create`. It is never put on a command line or
printed:

```bash
while read -r key name; do
  ssh homeserver "sudo -n grep -m1 '^$key=' /var/dockge/stacks/honeypot-init/.env | cut -d= -f2- | tr -d '\n'" \
    | python3 ops/swarm/stackctl.py secret create "$name"
done <<'LIST'
MAXMIND_ACCOUNT_ID init_maxmind_account_id_v1
MAXMIND_LICENSE_KEY init_maxmind_license_key_v1
LIST
```

## Cutover

1. Record the newest `.mmdb` and threat-CIDR file mtimes.
2. `docker stop hp-geoipupdate hp-threat-cidrs-refresh`. They are kept as the
   rollback; one writer per database directory.
3. `ops/swarm/stackctl.py ensure init`.
4. Prove: both services are `healthy` on `supermicro`, threat-cidrs-refresh
   rewrites its CSV after its start delay, geoipupdate logs a run, and Arcane
   lists the stack with its sync `success`.

## Rollback

```bash
docker service scale init_geoipupdate=0 init_threat-cidrs-refresh=0
# on the homeserver:
docker start hp-geoipupdate hp-threat-cidrs-refresh
```
