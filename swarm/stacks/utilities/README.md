# utilities (#4806, #3587 phase D step 2)

The host watchdogs of the Compose project `honeypot-utilities` as a stack
pinned to the homeserver (`node.hostname == supermicro`): `log-maintenance`,
`docker-socket-proxy`, `disk-space-monitor`, `autoheal`, `docker-hygiene` and
`reporter`. Every service is `apiary.pause: never`, as before.

- The three scripts and the reporter whitelist are the swarm configs
  `utilities_*_vN` from `configs/` (kept equal to the Compose copies by
  `scripts/tests/test_4806_utilities_stack.py`; bump `N` when one changes).
- Each service joins only the network it uses: `proxy` (internal, the socket
  proxy and its two clients), `isolated` (internal, log-maintenance alone),
  `apiary-es` (disk-space-monitor, `https://elasticsearch:9200`) and `egress`
  (the reporter, for the abuse-report APIs once it is live).
- disk-space-monitor's ES user comes from the external secrets
  `utilities_disk_monitor_es_username_v1` and `..._password_v1`.
- The reporter keeps the volume `reporter-data` (dedup store, audit log) and
  runs dry-run, as the live `.env` does. Going live means adding its keys as
  secrets here.
- autoheal still restarts unhealthy Compose containers labelled
  `autoheal=true`. It retires with the last of them.

The Compose services stay as `legacy` rollback copies.

## Secrets (once, from stdin)

```bash
# on the homeserver; the values come from the project .env, never a command line
sudo grep -m1 '^DISK_MONITOR_ES_USERNAME=' /var/dockge/stacks/honeypot-utilities/.env \
  | cut -d= -f2- | tr -d '\n' | docker secret create utilities_disk_monitor_es_username_v1 -
sudo grep -m1 '^DISK_MONITOR_ES_PASSWORD=' /var/dockge/stacks/honeypot-utilities/.env \
  | cut -d= -f2- | tr -d '\n' | docker secret create utilities_disk_monitor_es_password_v1 -
```

## Cutover

1. Record the state: `reporter-data` `metrics.json` and dedup-store mtimes, the
   last `docker-hygiene` and `disk-space-check` log lines.
2. `docker stop hp-reporter hp-docker-hygiene hp-autoheal hp-disk-space-monitor
   hp-log-maintenance hp-docker-socket-proxy` (kept as the rollback; one writer
   per state file).
3. `ops/swarm/stackctl.py ensure utilities`.
4. Prove:
   - all six tasks run on `supermicro`, `healthy`;
   - autoheal and docker-hygiene reach the proxy (`/_ping` through it from the
     autoheal task);
   - disk-space-monitor reads `_cat/allocation` with its own user;
   - log-maintenance keeps rotating (its next pass logs);
   - the reporter rewrites `metrics.json` and reads past its saved offsets;
   - Arcane lists the stack and its sync is `success`.

## Rollback

```bash
docker service scale utilities_reporter=0 utilities_docker-hygiene=0 \
  utilities_autoheal=0 utilities_disk-space-monitor=0 \
  utilities_log-maintenance=0 utilities_docker-socket-proxy=0
# on the homeserver:
docker start hp-docker-socket-proxy hp-log-maintenance hp-disk-space-monitor \
  hp-autoheal hp-docker-hygiene hp-reporter
```
