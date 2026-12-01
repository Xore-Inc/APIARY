# Elasticsearch security (#3981)

The real data cluster (Swarm service `elasticsearch_es`, cluster
`docker-cluster`) runs with X-Pack security, TLS on HTTP and transport, and
one user per consumer. **The ES decoys are out of scope and stay
unauthenticated:** the multipot decoy (public 9200, homeserver 19200, banner
7.17.9) and elasticpot (9201) are separate Swarm services on their own decoy
overlays with no route to the real cluster.

## CA and certificates

Everything lives on the homeserver under `/etc/apiary/es-security` (root,
0700):

| Path | What |
|---|---|
| `ca/ca.key` | the APIARY Elasticsearch CA key (RSA 4096, root 0400). Never copied anywhere. |
| `ca/ca.crt` | the CA certificate (10 years). Public; also at `/etc/apiary/es-ca.crt` (0644) for bind mounts. |
| `node/node.key`, `node/node.crt` | the node key and certificate (825 days), SANs `elasticsearch`, `elasticsearch_es`, `tasks.elasticsearch_es`, `es`, `localhost`, `127.0.0.1` |
| `users/<user>.pass` | one generated password per ES user (0600), written by `scripts/es-security-provision.py` |

`/etc/apiary/es-clients/<user>.curlrc` (root 0600) holds the credential of the
host tools that call curl with `-K` (the operator-state export, the GPU queue,
the freshness watch, the payload store sync, `apiary-admin`).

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
- **Compose and host tools:** through `hp-elasticsearch-shim`.
  - `9243`: TLS end to end (passthrough to ES). Consumers use
    `https://elasticsearch:9243`, the CA (`/etc/apiary/es-ca.crt`) and their
    own user.
  - `9200`: plain HTTP, transitional only. With `ES_SHIM_UPSTREAM_TLS=1` in
    the honeypot-elk `.env` the shim opens TLS to ES itself. Removed in
    stage 3.
- Credentials sit in the stack's `.env` (root 0600) or a root 0600 file,
  never in a compose `environment:` value in git and never on a command line.

## Stages and rollback

1. Snapshot, then security + TLS on with `xpack.security.authc.anonymous.roles:
   superuser`: requests without credentials still work, and the credentials
   that are sent are checked. Users and roles provisioned (`--bootstrap`),
   Kibana on https + its token, `ES_SHIM_UPSTREAM_TLS=1`.
2. Each consumer gets its user, the CA and `https://elasticsearch:9243`.
3. The anonymous lines are removed (ES restart): no credentials = 401. The
   shim's 9200 listener goes.
4. The shim leaves `honeynet`; consumers reach it on the internal bridge
   `apiary-es-clients`.

Rollback: set `xpack.security.enabled: "false"` (drop the other
`xpack.security.*` lines) and `stackctl deploy elasticsearch`; set
`ES_SHIM_UPSTREAM_TLS=0` and recreate the shim; revert the kibana stack and
`stackctl deploy kibana`. Data is unaffected (the `.security` index stays and
is ignored). Consumers that send credentials keep working against an
unsecured cluster.

## Rotation

- A user's password: delete `users/<user>.pass`, re-run the provisioner,
  update that consumer's `.env`/file and recreate it.
- The node certificate (before `notAfter`, 2029-03): sign a new one with the
  CA, create `es_node_crt_v2`/`es_node_key_v2`, point the stack at them,
  `stackctl deploy elasticsearch`.
