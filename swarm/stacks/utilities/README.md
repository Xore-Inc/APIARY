# utilities (#4806, #3587 phase D step 2)

The host watchdogs of the Compose project `honeypot-utilities` as a stack
pinned to the homeserver (`node.hostname == supermicro`): `log-maintenance`,
`docker-socket-proxy`, `disk-space-monitor`, `autoheal`, `docker-hygiene` and
`reporter`. Every service is `apiary.pause: never`, as before.

- The three scripts and the reporter whitelist are the swarm configs
  `utilities_*_vN` from `configs/` (copies of the files in
  `arcane/home/honeypot-utilities`, held equal by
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

## Secrets (once, from stdin)

The values come from the Compose project's `.env` on the homeserver and are
piped into `stackctl secret create`, never put on a command line or printed:

```bash
for k in USERNAME PASSWORD; do
  n=$(echo "$k" | tr 'A-Z' 'a-z')
  ssh homeserver "sudo -n grep -m1 '^DISK_MONITOR_ES_$k=' /var/dockge/stacks/honeypot-utilities/.env | cut -d= -f2- | tr -d '\n'" \
    | python3 ops/swarm/stackctl.py secret create "utilities_disk_monitor_es_${n}_v1"
done
```

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".
