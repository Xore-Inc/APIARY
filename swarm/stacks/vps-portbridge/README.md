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
