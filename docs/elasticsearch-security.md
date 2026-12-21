# Elasticsearch security (#3981)

The real data cluster (Swarm service `elasticsearch_es`, cluster
`docker-cluster`) runs with X-Pack security, TLS on HTTP and transport, and
one user per consumer. **The ES decoys are out of scope and stay
unauthenticated:** the multipot decoy (public 9200, homeserver 19200, banner
7.17.9) and elasticpot (9201) are separate Swarm services on their own decoy
overlays with no route to the real cluster.

## The decoy on :9200 is not the real cluster (#4012)

Anything that answers as **Elasticsearch 7.17.9, cluster `nexusai-logging-prod`**
(node `es-logs-01`) is the multipot decoy. It is built to be taken for a
production logging cluster, so it fools operators, scripts and agents exactly as
it fools attackers, and it stays that way: its banner, responses and open access
never change. Where it listens:

| Where | Address |
|---|---|
| public (VPS portbridge, PROXY protocol) | `<vps>:9200` |
| homeserver, WireGuard side | `10.8.0.2:19200` (container port 9200, Swarm stack `sensor-multipot`) |

The **real cluster** has no host port and no unauthenticated endpoint. It is reached
only as `https://elasticsearch:9200` from a container on the internal Swarm
overlay `apiary-es`, with the CA and a user from the matrix below. Rules for people
and agents:

- Never point a tool at `:9200` or `:19200` on a WireGuard or public address, and never
  read what it returns as fleet data. A cluster that answers without credentials is
  not the real one.
- `curl` against the cluster means `curl -K /etc/apiary/es-clients/<user>.curlrc
  --cacert /etc/apiary/es-ca/ca.crt https://elasticsearch:9200/...` from a container
  on `apiary-es` (see "How consumers connect").
- Every script in `scripts/` that takes an ES URL refuses an endpoint that answers as
  the decoy (`scripts/lib/es_decoy_guard.py`, `scripts/lib/es-decoy-guard.sh`; copied
  into each script and kept identical by `scripts/tests/test_4012_es_decoy_guard.py`,
  which also fails for a new script that takes an ES URL without it). The probe sends no
  credentials, so a secured cluster answers 401 and passes. The decoy's own events are
  data (`honeypot.sensor: multipot`, `honeypot.proto: elasticsearch`), not a cluster.
- `vps/test-services.sh` checks public 9200 for the decoy banner instead of accepting
  any listener, so a different service on that port shows up as a failure.

## CA and certificates

Everything lives on the homeserver under `/etc/apiary/es-security` (root,
0700):

| Path | What |
|---|---|
| `ca/ca.key` | the APIARY Elasticsearch CA key (RSA 4096, root 0400). Never copied anywhere. |
| `ca/ca.crt` | the CA certificate (10 years). Public; also at `/etc/apiary/es-ca/ca.crt` (directory 0755, file 0644), the directory every consumer bind-mounts read-only (a missing directory is created empty instead of a file path turning into a directory), and `/etc/apiary/es-ca.crt`. |
| `node/node.key`, `node/node.crt` | the node key and certificate (825 days), SANs `elasticsearch`, `elasticsearch_es`, `tasks.elasticsearch_es`, `es`, `localhost`, `127.0.0.1` |
| `users/<user>.pass` | one generated password per ES user (0600), written by `scripts/es-security-provision.py` |

`/etc/apiary/es-clients/<user>.curlrc` (root 0600) holds the credential of the
host tools that call curl with `-K` (the operator-state export, the GPU queue,
the freshness watch, the payload store sync, the LLM benchmark's suite
builders (`apiary-llm-bench`, read-only), the doc-count watch's root helper
(`apiary-doc-count-watch`: counts and ILM state only, #4321), `apiary-admin`).

Swarm secrets (created on the homeserver, `docker secret create NAME -`):
`es_node_key_v1`, `es_node_crt_v1`, `es_ca_crt_v1`, `es_monitor_password_v1`
(the elasticsearch stack), `kibana_es_token_v1`,
`kibana_anonymous_password_v1`, `es_ca_crt_v1` (the kibana stack).

**SNI:** Java refuses `elasticsearch_es` as an SNI host name (underscore),
answering `illegal parameter`. Clients connect by `elasticsearch` (or send no
SNI); the shim dials the service name with `snihost=elasticsearch`.

## Roles and users

`ops/elasticsearch/security.json` is the whole matrix (no passwords). Apply
it on the homeserver with:

```bash
sudo python3 -I scripts/es-security-provision.py            # as apiary-admin
sudo python3 -I scripts/es-security-provision.py --check    # every user authenticates
```

Since #4892 the shim is a stopped rollback copy. When the shim isn't running
(and `ES_PROVISION_ADDR` is unset), the provisioner runs itself in a throwaway
container on `apiary-es`. It uses the same script, config, password and curl-config
directories and CA, and talks to `https://elasticsearch:9200`. The host's root
namespace cannot reach the overlay. With the shim running (a rollback), it dials
the shim's bridge addresses as before (#4328). `ES_PROVISION_ADDR=<host>:<port>`
forces one address.

`--bootstrap` authenticates anonymously and only works while the stage-1
anonymous superuser exists. Kibana's own system user is the `elastic/kibana`
service account; its token is the `kibana_es_token_v1` secret. Browser
sessions behind the VPS OIDC gateway are Kibana's anonymous provider, user
`apiary-kibana-viewer` (Kibana features + read on the telemetry indices).

ILM and SLM run with the security headers of whoever last PUT the policy, so
`hp-elasticsearch-setup` (user `apiary-es-setup`) re-PUTs them after the
switch.

## How consumers connect

- **Swarm** (Kibana): `https://elasticsearch:9200` on `apiary-es`, CA verified.
- **Compose and host tools** (#4892): `https://elasticsearch:9200` from a
  container on the attachable, internal overlay `apiary-es`. This covers the
  homeserver timers (feeds, Sigma, reputation, sensor freshness), the
  operator-state backup, the gpu-queue clients, the doc-count watch and
  honeypot-init's one-shots. Each uses the CA (`/etc/apiary/es-ca/ca.crt`)
  and its own user. Until #4892 they went through `hp-elasticsearch-shim`, a
  TCP passthrough on `:9243` on the bridges `apiary-es-clients` and
  `honeypot-llm-data`. The shim is now a stopped rollback copy (legacy
  profile). Honeynet, the sensor/decoy overlays and the host network have no
  ES port.
- Credentials sit in the stack's `.env` (root 0600) or a root 0600 file,
  never in a compose `environment:` value in git and never on a command line.

### Variables per stack (values only in the stack's 0600 `.env`)

| Stack | Consumer | Variables |
|---|---|---|
| honeypot-elk | Filebeat / extracted-file importer / EveBox | `FILEBEAT_ES_*`, `EXTRACTED_FILES_ES_*`, `EVEBOX_ES_*` (`_URL`, `_USERNAME`, `_PASSWORD`) |
| honeypot-elk | Arkime capture / viewer | `ARKIME_ES_URL`, `ARKIME_CAPTURE_ES_BASIC_AUTH`, `ARKIME_VIEWER_ES_BASIC_AUTH` (`user:password`) |
| honeypot-backend-workers | worker / importer / payload inventory | `WORKER_ES_*`, `IMPORTER_ES_*`, `PAYLOAD_INVENTORY_ES_*` |
| honeypot-dashboard | backend-mounted | `BACKEND_MOUNTED_ELASTICSEARCH_URL`, `BACKEND_MOUNTED_ES_USERNAME`, `BACKEND_MOUNTED_ES_PASSWORD` |
| honeypot-dashboard-backend | backend | `ELASTICSEARCH_URL`, `BACKEND_ES_USERNAME`, `BACKEND_ES_PASSWORD` |
| honeypot-utilities | disk-space-monitor | `DISK_MONITOR_ES_*` |
| honeypot-init | elasticsearch-setup / arkime-init / kibana-setup | `ES_SETUP_ES_*`, `ARKIME_ES_URL` + `ARKIME_INIT_ES_BASIC_AUTH`, `KIBANA_SETUP_USERNAME`/`_PASSWORD` |
| ml-worker / auth-events-worker / llm-worker | the worker | `ML_ES_*`, `AUTH_EVENTS_ES_*`, `LLM_ES_*` |

Every stack also takes `APIARY_ES_CA_CERT=/etc/apiary/es-ca/ca.crt`. Host
tools read `/etc/apiary/es-clients/<user>.curlrc`: the GPU queue
(`GPU_QUEUE_ES_CURL_CONFIG`), the freshness watch (its unit mounts it), the
payload store sync (`PAYLOAD_STORE_ES_CURLRC`) and the operator-state export
(`ES_CURL_CONFIG`).

## Stages (done 2026-12-01) and rollback

1. Snapshot, then security + TLS with a temporary anonymous superuser, so
   nothing broke while consumers moved; users/roles provisioned
   (`--bootstrap`), Kibana on https + its token.
2. Each consumer got its user, the CA and `https://elasticsearch:9243`.
3. Anonymous access removed (ES restart): no credentials = 401.
4. The shim's plain port 9200 removed and the shim taken off honeynet.

Rollback: set `xpack.security.enabled: "false"` (drop the other
`xpack.security.*` lines) and `stackctl deploy elasticsearch`; give the shim
back a plain `9200` listener on honeynet (revert the honeypot-elk compose)
and point consumers at `http://elasticsearch:9200`; revert the kibana stack
and `stackctl deploy kibana`. A softer step back is re-adding
`xpack.security.authc.anonymous.roles: superuser` (stage 1). Data is
unaffected (the `.security` index stays and is ignored when security is
off).

Manual operator tools (the `scripts/backfill-*` family, check scripts,
`es-operator-state-backup.py --restore`) need a credential too: run them
with `/etc/apiary/es-clients/apiary-admin.curlrc` (`curl -K`), and the CA.

## Compose rollback copies (#3887)

`arcane/home/honeypot-elk/compose.yml` still carries `hp-elasticsearch` and
`hp-kibana` under `profiles: [legacy]`: the stopped rollback from before the
Swarm stacks (#3596). **They have no security and must never start without the
guard below.** The Elasticsearch copy mounts the same `es-data` volume as the
secured cluster, so started as it stands it would answer every index to
anyone on `honeynet` or `honeypot-llm-data` with no credential; the Kibana copy
has no token for the secured cluster and used to default its saved-objects
encryption key to a value that is public in this repo.

- Both copies run behind an entrypoint wrapper that exits 78 with the reason
  instead of starting:
  - `hp-elasticsearch` unless `xpack.security.enabled=true` is in its
    environment;
  - `hp-kibana` unless it has a real saved-objects key (`KIBANA_ENCRYPTION_KEY`,
    32+ characters, never the old placeholder; generate with
    `openssl rand -hex 32`) and a service-account token
    (`LEGACY_KIBANA_ES_TOKEN`) for the secured cluster. The key is never
    waived.
- Break-glass: `LEGACY_ROLLBACK_ALLOW_INSECURE=expose-without-security` in the
  project `.env` waives the security and token checks, and only after the
  container is recreated (`docker start` of an existing container cannot pass
  it). The cluster's data is then open to honeynet: use it only with the Swarm
  service scaled to 0 and the segment isolated, and remove it again.
- Making a copy secure for real means the node key/certificate/CA from
  `/etc/apiary/es-security` in a bind mount the container's user can read and
  the `xpack.security.*` settings of `swarm/stacks/elasticsearch/stack.yml`;
  that has not been done, because the Swarm stack is the supported path.
- An object encrypted under the Swarm Kibana's key cannot be read by the
  Compose copy; rotate with `xpack.encryptedSavedObjects.keyRotation.decryptionOnlyKeys`
  if that ever matters.

The guard is pinned by `scripts/tests/test_3887_rollback_guard.py`, which runs
the real wrapper.

## Rotation

- A user's password: delete `users/<user>.pass`, re-run the provisioner,
  update that consumer's `.env`/file and recreate it.
- The node certificate (before `notAfter`, 2029-03): sign a new one with the
  CA, create `es_node_crt_v2`/`es_node_key_v2`, point the stack at them,
  `stackctl deploy elasticsearch`.
