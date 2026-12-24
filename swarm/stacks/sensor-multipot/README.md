# sensor-multipot (#3593, phase 6)

The multi-protocol decoy `hp-multipot` as a swarm stack pinned to the homeserver
(`node.labels.sensor == true`). Same image (GHCR, pinned by digest from the
`image-digests` manifest of the Containers run on main `40cb3fa6`) and the same
environment as under Compose before.

## Port remap (decided 2026-11-30, Xore approved)

Swarm host-mode ports bind every node address, so the homeserver ports that
collide with local listeners move. The VPS portbridge maps each public port to
the new homeserver port. Attackers see the same public ports. The container keeps
the ports the sensor expects, so events keep `honeypot.port` = the emulated port.

| service | public (VPS) | homeserver (new) | container |
|---|---|---|---|
| Elasticsearch decoy | 9200/tcp | 19200 | 9200 |
| PostgreSQL decoy | 5432/tcp | 19432 | 5432 |
| Redis decoy | 6379/tcp | 19379 | 6379 |
| VNC | 5900/tcp | 19590 | 5900 |
| Docker API | 2375/tcp | 19375 | 2375 |
| POP3 | 110/tcp | 19110 | 110 |
| IMAP | 143/tcp | 19143 | 143 |
| SOCKS | 1080/tcp | 19180 | 1080 |
| 2575/tcp | 2575 | 19257 | 2575 |
| 5555/tcp | 5555 | 19555 | 5555 |

All ten are `:pp` rules on the VPS (PROXY_PROTOCOL=1). The new ports are in
`ops/firewall/hosts/homeserver-swarm-host-ports.txt`, so
`home-swarm-host-guard.sh` drops NEW flows to them from anywhere except the VPS
hub on wg0. The same mapping is in `swarm/stacks/vps-portbridge/stack.yml` (RULES).

## Settings of the installation

Everything the decoys say about the machine they pretend to be (names, versions,
images, files, keys) comes from one JSON file that is different for every
installation and never in this repository.
`arcane/home/honeypot-multipot/multipot/testdata/identity.example.json` shows the
format with made-up values; do not deploy it.

On the homeserver, once, before the first deploy that mounts it:

```sh
sudo install -d -m 0550 -o 65534 -g 65534 /opt/stacks/apiary/state/multipot
sudo install -m 0400 -o 65534 -g 65534 identity.json /opt/stacks/apiary/state/multipot/identity.json
```

The owner matters: the image runs as uid 65534 with group 0.

A protocol whose section is missing or incomplete does not open its port and
writes one `identity_missing` event. Elasticsearch and SOCKS need no section.

## Files clients send

They are kept as captures in `/opt/stacks/apiary/logs/multipot/uploads`, named by
their SHA-256, mode 0440, and are never opened or run by the sensor. The
`file_upload` event carries the hash in `honeypot.shasum`. Limits: 64 MiB per file
(`UPLOAD_MAX_FILE`), 1 GiB in total (`UPLOAD_MAX_TOTAL`), an eighth of that per
address and day, counted unpacked. When the store is full, files are still hashed
and logged, but not kept. The `utilities` stack removes files after
`HONEYPOT_RETENTION_DAYS` (`MULTIPOT_UPLOAD_RETENTION_DAYS` overrides it), and the
sensor notices within ten minutes.

## Limits

All protocols share one process, so each has limits: 4096 connections in total, an
eighth of them only for Elasticsearch, 64 per address (`MAX_CLIENTS_PER_SOURCE`;
an IPv6 /64 counts as one address, Elasticsearch has no such limit) and one hour
per connection. Memory for requests, for answers a client has not read yet and
for what a visitor changes is counted and capped per address and in total.
Elasticsearch answers at any time; all other protocols together get half a
processor, shared equally between addresses. Commands are answered by a model with
a fixed amount of work and time; no process is started and no outgoing connection
is made. A session ends when its client leaves.

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".
