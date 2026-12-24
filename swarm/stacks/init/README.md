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

## User of geoipupdate

It runs as the owner of `/opt/stacks/apiary/analysis/geoip` (980:977), without
capabilities. Files an older revision wrote as root need this once, before the
deploy:

```bash
ssh homeserver sudo -n chown -R 980:977 /opt/stacks/apiary/analysis/geoip
```

`threat-cidrs-refresh` installs its tools at every start and stays root for that.

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".

## The CIDR updater's user

`threat-cidrs-refresh` runs as 980:977, the owner of
`/opt/stacks/apiary/analysis/threat-intel`, without capabilities (#5272). It
needs no change of owner: it replaces `threat-cidrs.csv` by a rename, and the
file stays world readable. Way back: the previous revision.

A failed run is tried again after 15 minutes. The service is unhealthy when
`threat-cidrs.csv` is older than 26 hours.
