# elk (#4806, #3587 phase D step 4)

The ingest and analysis services of the Compose project `honeypot-elk` as a
stack pinned to the homeserver (`node.hostname == supermicro`): `filebeat`,
`evebox`, `pcap-sync`, `arkime-capture`,
`arkime-viewer`, `extracted-file-importer` and `zeek-proxy` (host network).
Elasticsearch and Kibana are their own stacks (#3596). Three Compose containers
stay in honeypot-elk:
- `hp-arkime-pcap-init`, the one-shot chown of the pcap volume (swarm jobs
  re-run forever on this cluster, #4910);
- `hp-elasticsearch-shim`, for the Compose consumers of
  `elasticsearch:9200/9243`;
- `hp-filebeat-relay`, which answered as `filebeat:5066` on honeynet for the
  Compose backend and worker and forwards to the stack's filebeat on the
  attachable overlay `elk_metrics`. Since #3592 (groups 4 and 5) both are
  stacks on `elk_metrics`, so the relay is a stopped `legacy` rollback copy
  (#4892), started only together with their Compose rollback.

The shim still serves the host timers and one-shots that run on the
`apiary-es-clients` bridge (#4892).

- Configs (`configs/`, `elk_*_vN`) are copies of the Compose files
  (`scripts/tests/test_4806_elk_stack.py`); bump `N` when one changes.
- Secrets: one ES user per service, as in Compose, plus
  `arkime_password_secret_v1` shared with the init stack's arkime-init.
- evebox (19636) and arkime-viewer (19080) publish host-mode ports. They are
  in the guard list, and the VPS edge-evebox and edge-arkime stacks reach them
  over the hub as before.

## Secrets (once, from stdin)

```bash
while read -r key name; do
  ssh -n homeserver "sudo -n grep -m1 '^$key=' /var/dockge/stacks/honeypot-elk/.env | cut -d= -f2- | tr -d '\n'" \
    | python3 ops/swarm/stackctl.py secret create "$name"
done <<'LIST'
FILEBEAT_ES_USERNAME elk_filebeat_es_username_v1
FILEBEAT_ES_PASSWORD elk_filebeat_es_password_v1
EVEBOX_ES_USERNAME elk_evebox_es_username_v1
EVEBOX_ES_PASSWORD elk_evebox_es_password_v1
EXTRACTED_FILES_ES_USERNAME elk_extracted_files_es_username_v1
EXTRACTED_FILES_ES_PASSWORD elk_extracted_files_es_password_v1
ARKIME_CAPTURE_ES_BASIC_AUTH elk_arkime_capture_es_basic_auth_v1
ARKIME_VIEWER_ES_BASIC_AUTH elk_arkime_viewer_es_basic_auth_v1
LIST
```

## Cutover

filebeat's registry (`state/filebeat`) must never have two readers, and a
second reader re-ships from its own offsets.

1. Baseline: per-index ingest over the last hour (`honeypot-v2`,
   `suricata-v2-*`, `zeek-proxy-v1-*`, `arkime_sessions3-*`,
   `extracted-files-v1`), and the newest `log.pcap.*` in arkime-raw and
   `arkime_files_v30`.
2. Free the host ports and the readers:
   ```bash
   docker stop hp-filebeat hp-evebox hp-arkime-viewer hp-arkime-capture \
     hp-pcap-sync hp-extracted-file-importer hp-zeek-proxy
   ```
   They are kept as the rollback. Then back up the registry:
   `tar -C /opt/stacks/apiary/state -czf filebeat-registry-<ts>.tgz filebeat`.
3. Install the guard list with tcp 19636 and 19080 (the usual
   `home-swarm-host-guard` install with an auto-restore timer).
4. `ops/swarm/stackctl.py ensure elk`.
5. Start the relay: an Arcane `up` of the files-only honeypot-elk project, or
   `docker compose up -d --no-deps filebeat-relay`. Install the overlay-attach
   list.
6. Prove:
   - all tasks are `healthy` on `supermicro`;
   - ingest per index is back at the baseline rate;
   - no duplicate burst: the hour after has no spike over the baseline and no
     repeated `log.offset` for one file;
   - `http://filebeat:5066` answers from `hp-apiary-backend`;
   - evebox and the viewer answer through the VPS edge stacks;
   - a new pcap is indexed in `arkime_files_v30`, and zeek-proxy logs grow;
   - 19636 and 19080 are filtered from the LAN.

## Rollback

- **Filebeat** (and, as the first choice, every other service here): the
  previous image digest, see
  [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md), "Rollback", with
  `stackctl.py rollback elk -s elk_filebeat`. The registry is a bind mount and
  stays, so the previous build goes on where the current one stopped. The
  container `hp-filebeat` is removed (#5006).
- **The other services back to Compose**, only until their stopped copies are
  removed (#3956). They need the retired Elasticsearch shim first:

  ```bash
  docker service scale elk_evebox=0 elk_arkime-viewer=0 elk_arkime-capture=0 \
    elk_pcap-sync=0 elk_extracted-file-importer=0 elk_zeek-proxy=0
  # on the homeserver, once the tasks are gone:
  docker start hp-elasticsearch-shim
  docker start hp-zeek-proxy hp-extracted-file-importer hp-pcap-sync \
    hp-arkime-capture hp-arkime-viewer hp-evebox
  ```
