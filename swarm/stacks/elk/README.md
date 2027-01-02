# elk (#4806, #3587 phase D step 4)

The ingest and analysis services of the Compose project `honeypot-elk` as a
stack pinned to the homeserver (`node.hostname == supermicro`): `filebeat`,
`evebox`, `pcap-sync`, `arkime-capture`,
`arkime-viewer`, `extracted-file-importer` and `zeek-proxy` (host network).
Elasticsearch and Kibana are their own stacks (#3596). One Compose job
stays in honeypot-elk: `hp-arkime-pcap-init`, the one-shot chown of the pcap
volume (swarm jobs re-run forever on this cluster, #4910).

- Configs (`configs/`, `elk_*_vN`) are copies of the files in
  `arcane/home/honeypot-elk`
  (`scripts/tests/test_4806_elk_stack.py`); bump `N` when one changes.
  `pcap-sync.sh` and `pcap-recording.ere` exist only here (the copier, and its
  rule for what a recording is, which the host watches read too).
- Secrets: one ES user per service, as in Compose, plus
  `arkime_password_secret_v1` shared with the init stack's arkime-init.
- evebox (19636) and arkime-viewer (19080) publish host-mode ports. They are
  in the guard list, and the VPS edge-evebox and edge-arkime stacks reach them
  over the hub as before.

`arkime-viewer` runs as `nobody:daemon`, like `arkime-capture` (#5272). The
files it reads are world readable and nothing changes its owner; the stack file
gives it its two secrets as that user. The recording volume is mounted read
only. Way back: the previous revision.

## Files cut out of network traffic (#5477)

`extracted-file-importer` keeps its read positions and the list of files that
are read and not yet stored in `/state/extracted-files.json`. The list holds
`QUEUE_MAX` entries (5000); when it is full, no further lines are read. It
writes `dashboard-extracted-files-status-v1` each cycle: how many wait, since
when, what was refused or given up, and how many Zeek logs were removed before
they were read to the end. Source health shows it. The logs and carved files are
removed by log-maintenance after their retention (`JSON_RETENTION_MINUTES`,
about two days as configured), so an outage of the store longer than that loses
files, and the counts say so.

Before the first deploy of that revision the role `apiary_extracted_files`
needs its grant on the status index (`ops/elasticsearch/security.json`).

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

## Users

`evebox` and `extracted-file-importer` run as 65534. Their folders need this
once, before the first deploy of that revision (stop the two services first; the
previous revision runs as root without capabilities, so going back needs the
same line with `0:0`):

```bash
ssh homeserver 'sudo -n chown -R 65534:65534 /opt/stacks/apiary/state/extracted-files \
  "$(sudo -n docker volume inspect -f "{{.Mountpoint}}" honeypot-elk_evebox-config)"'
```

`filebeat` and `zeek-proxy` read files of several owners or the network
interface and stay root with the one or two capabilities they need.

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".

## The pcap-sync user

`pcap-sync` runs as 998:998, the owner of its source and target folders
(#5272). Files it wrote as root change their owner once:

```bash
sudo find /opt/stacks/apiary/logs/arkime-raw -user root -exec chown 998:998 {} +
```

Way back: the previous revision; the owner can stay 998.
