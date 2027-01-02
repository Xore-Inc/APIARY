# vps-portbridge (#3595, #3587 phase H step 3)

The VPS's public port forwarding as a stack pinned to the edge node
(`node.labels.edge == true`):

- `portbridge` binds every honeypot port on the public address and forwards it
  over WireGuard to the homeserver. It writes `portbridge.json` and
  `portbridge-udp.json` under `/opt/stacks/apiary/logs/portbridge`.
- `p0f` makes the passive OS guess that portbridge folds into each
  connection line.
- `log-maintenance` prunes the rotated connection logs.
- `blackhole-refresh` keeps maltrail's mass-scanner list
  (`mass_scanner.txt`, about 17k addresses) in the `vps_portbridge-blackhole`
  volume, refreshed daily. **It is on since 2026-12-21 (Xore, #4929).**
  portbridge closes a connection from a listed address right after `accept`
  (TCP) or refuses the new session (UDP). It never dials the honeypot and
  writes no connection-log line. **So known mass scanners no longer reach the
  honeypots and are absent from `portbridge-v2`, the sensor indices and the
  dashboard's attack views.** Suricata and Zeek sniff the public interface
  independently, so they still record those scanners. portbridge re-reads the
  list every 15 minutes. To turn it off, set `replicas: 0` in `stack.yml` and
  run `ops/swarm/stackctl.py ensure vps-portbridge`. A `docker service scale`
  only lasts until the next ensure resets it.
  - The task trusts the host's CA bundle (`CURL_CA_BUNDLE`, mounted
    read-only), because the VPS endpoint proxy re-signs GitHub's TLS (#4929).
  - Its healthcheck fails once `mass_scanner.txt` is older than 49 hours,
    so a refresh that never succeeds shows as unhealthy.
  - The manual (operator) list, `manual.txt`, is separate. The host timer
    `apiary-manual-blackhole-pull` writes it into the same volume
    (`vps/install-manual-blackhole-pull.sh`).

`stack.yml` is the source of truth for the RULES string:
`Xore-Inc/apiary-sensors:tools/apiary_addon.py`, `vps/check-firewall-portbridge-sync.sh` and the
backend's topology test read it from there, and
`Xore-Inc/apiary-sensors:tools/apiary addon enable/disable` edits it. `configs/` holds byte-identical
copies of the two scripts. After changing one of them, copy it again and bump
its `vps-portbridge_*_vN` name.

Health: portbridge's image is `FROM scratch`, so its check is
`portbridge -healthcheck` (`vps/portbridge/health.go`). Every RULES port must
be held by the task's PID 1. The check reads the kernel's socket tables
rather than opening a probe connection, so it never sends a fake attacker hit
to a honeypot.

## A share for each UDP source

A UDP sensor sees the relay's address for every visitor. For the ports in
`UDP_SOURCE_LIMIT_PORTS` portbridge gives each source address a share of its
own (5 datagrams a second, 20 at once, 16 sessions), whatever source ports it uses, and
drops the rest before they open a session. Other ports are not limited. Every
10 seconds in which a rule refused sessions (table full) or dropped datagrams,
its log gets one line with the counts.

## Limits for a slow answer

A service whose answer has no end would send as fast as its visitor reads, and
all of it crosses the tunnel. For the TCP ports in `TCP_SLOW_PORTS` portbridge
hands the answer on slowly and bounds the connections (`vps/portbridge/slow.go`).
Other ports are relayed as before.

The ports are in the stack file:

| Setting | What it does |
|---|---|
| `TCP_SLOW_PORTS` | The listen ports these limits are for. |
| `TCP_SLOW_BEHIND_PROXY` | `true`: every connection comes from a proxy, so the relay does not tell visitors apart and the proxy counts them. |
| `TCP_SLOW_LIMITS_FILE` | The private file with the amounts (below). |
| `TCP_SLOW_OWN_FILE` | Where the relay keeps amounts it made up itself. |
| `CONN_LOG_REFUSED` | A file that gets one record a minute with the reason and the number of refused connections. |

The amounts are private, because whoever knows them knows how far to go. They are
lines `NAME=number` in the secret `slow_limits`:

| Name | Range | What it does |
|---|---|---|
| `TCP_SLOW_BYTES_PER_SECOND` | 1024 to 16384 | The most one connection gets each second after its opening; each has a pace of its own below that. |
| `TCP_SLOW_FIRST_BYTES` | 4096 to 131072 | What an address gets at once, as its opening; it refills at the rate above, so coming back does not bring a new one. Behind a proxy each connection has its own. |
| `TCP_SLOW_VISITOR_CONNECTIONS` | 2 to 64 | Connections one address (IPv6: one /64) may hold at the same time. Not used behind a proxy. |
| `TCP_SLOW_CONNECTIONS` | 8 to 256 | Connections all addresses together may hold on one port. |

Choose them so that connections times bytes, over all doors, stay under the ceiling
below. A name that is missing or out of its range is in the relay's log at the start,
without the value. The relay then takes an amount of its own: drawn once from the
lower quarter of the range and kept in `TCP_SLOW_OWN_FILE`, so there is always a limit
and not the same one on every installation. A listed port without a TCP rule is named
too. The start line of a limited port ends in `slow=true`.

A connection above a limit gets a record in `portbridge.json` with
`"event":"refused"` and the `reason`: `visitor_connections` or `all_connections`.
Each minute in which a port refused some, its log gets one line with the counts.

The same image runs as `hellpot` in `vps-edge`, behind Traefik, with a secret of its
own. Traefik counts visitors there (`slow-answer-visitor` in `vps/traefik/dynamic.yml`;
the number is `SLOW_ANSWER_VISITOR_CONNECTIONS`, 2 to 64, in the private settings of
`scripts/install-vps.sh`). Traefik's access log has
every visit with its address. How many found no place is in
`portbridge-refused.json`, which goes to `portbridge-v2-*` like the other records.

To set or change the amounts, write them into a private file, then:

```bash
ops/swarm/stackctl.py secret create vps-portbridge_slow_limits_v1 < /path/to/private/file
ops/swarm/stackctl.py secret create vps-edge_slow_limits_v1 < /path/to/other/private/file
```

Both secrets have to exist before the stacks are deployed. Without amounts of your own,
put one comment line (`# none`) in. A change is the next version of the secret, see
[`ops/swarm/README.md`](../../../ops/swarm/README.md).

These limits hold a service back through its connection. The ceiling for all such
services together is on the sending side, before the tunnel:
`ops/firewall/home-uplink-share.sh` on the homeserver, with its ports
in `ops/firewall/hosts/homeserver-uplink-share.txt` and a private rate. A new service of this kind
needs a place in both.

## Secret

`PUBLIC_IP` names the VPS address (the destination of the UDP Community ID),
so it is a secret, created once on a manager from the VPS Compose `.env`
without the value on a command line:

```bash
# on the VPS
sed -n 's/^PUBLIC_IP=//p' /root/vps/.env | tr -d '\n' | docker secret create vps-portbridge_public_ip_v1 -
```

portbridge reads it through `PUBLIC_IP_FILE`.

## Rollback

The previous image digest: [`docs/BACKEND-DEPLOY.md`](../../../docs/BACKEND-DEPLOY.md),
"Rollback".
