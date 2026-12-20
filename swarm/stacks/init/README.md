# init (#4806, #3587 phase D step 3)

The Compose project `honeypot-init` as a stack pinned to the homeserver
(`node.hostname == supermicro`).

| Service | Mode | Writes |
|---|---|---|
| `persona-log-init` | job | persona state, dionaea persona files, the log tree's dirs and owners, `log-init.done` |
| `elasticsearch-setup` | job | ES templates, pipelines, ILM, `elasticsearch-setup.done` |
| `honeypot-kibana-setup` | job | Kibana data views and saved searches |
| `arkime-init` | job | the Arkime DB and its admin user, `arkime-init.done` |
| `snare-clone` | job | the snare persona pages, `snare-clone.done` |
| `geoipupdate` | service | the GeoLite2 `.mmdb` files, daily |
| `threat-cidrs-refresh` | service | the threat-intel CIDR lists, daily |

The jobs are `mode: replicated-job`. Swarm runs a job when it is created and
again when its spec changes (a config `_vN` bump counts), never on a node
restart. A job is done when its task is `Complete` and its marker exists.
`stackctl deploy` reports a job `ok` as soon as it is submitted, so check
both by hand. Each job runs at most three times (`on-failure`) before it
stays failed.

Configs (`configs/`, `init_*_vN`): `elasticsearch-setup.sh`,
`honeypot-kibana-setup.sh`, `config.ini` and `composable-templates.js` are
copies of the Compose files. `log-init.sh` is the Compose log-init command.
`arkime-init.cmd` (not `.sh`, so the shell formatter leaves it byte-equal) is the Compose arkime-init command with `$$` read as `$`, and
the admin password read from a secret at run time.
`scripts/tests/test_4806_init_stack.py` checks all of them against their
Compose source.

## Secrets (once, from stdin)

Each value comes from the Compose project's `.env` on the homeserver and is
piped into `stackctl secret create`. It is never put on a command line or
printed:

```bash
while read -r key name; do
  ssh homeserver "sudo -n grep -m1 '^$key=' /var/dockge/stacks/honeypot-init/.env | cut -d= -f2- | tr -d '\n'" \
    | python3 ops/swarm/stackctl.py secret create "$name"
done <<'LIST'
ES_SETUP_ES_USERNAME init_es_setup_username_v1
ES_SETUP_ES_PASSWORD init_es_setup_password_v1
ES_HOME_NET init_es_home_net_v1
PUBLIC_IP init_public_ip_v1
KIBANA_SETUP_USERNAME init_kibana_setup_username_v1
KIBANA_SETUP_PASSWORD init_kibana_setup_password_v1
ARKIME_ADMIN_PASSWORD init_arkime_admin_password_v1
ARKIME_INIT_ES_BASIC_AUTH init_arkime_init_es_basic_auth_v1
ARKIME_PASSWORD_SECRET arkime_password_secret_v1
MAXMIND_ACCOUNT_ID init_maxmind_account_id_v1
MAXMIND_LICENSE_KEY init_maxmind_license_key_v1
LIST
```

`arkime_password_secret_v1` has no `init_` prefix: Arkime capture and viewer
must use the same value, and the elk stack (#4806 step 4) mounts it too.

## Cutover

1. Record the state: the marker mtimes in `state/init-markers/`, the newest
   `.mmdb` and threat-CIDR file mtimes.
2. `docker stop hp-geoipupdate hp-threat-cidrs-refresh hp-init-complete`. They
   are kept as the rollback; one writer per database directory. The one-shot
   containers have already exited.
3. `ops/swarm/stackctl.py ensure init`.
4. Prove:
   - every job task is `Complete` on `supermicro`;
   - each marker is rewritten (newer mtime);
   - the ES templates and Kibana data views are present;
   - geoipupdate and threat-cidrs-refresh are `healthy`;
   - Arcane lists the stack and its sync is `success`.

## Rollback

```bash
docker service scale init_geoipupdate=0 init_threat-cidrs-refresh=0
# on the homeserver:
docker start hp-geoipupdate hp-threat-cidrs-refresh hp-init-complete
```

The jobs need no rollback. They are idempotent, and the Compose one-shots can
re-run them: `docker compose --profile legacy up -d` in the project.
