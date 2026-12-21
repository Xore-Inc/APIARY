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

The Compose services in `vps/docker-compose.yml` stay defined behind
`profiles: [legacy]` as the rollback; the blackhole refresh keeps its
`blackhole` profile.

`vps/docker-compose.yml` stays the source of truth for the RULES string,
because `scripts/apiary_addon.py`, `vps/check-firewall-portbridge-sync.sh`
and the dashboard's topology parity test read it from there.
`scripts/apiary addon enable/disable` edit both copies together, and
`scripts/tests/test_3595_vps_portbridge_stack.py` holds them equal. `configs/`
holds byte-identical copies of the two scripts. After changing one of them,
copy it again and bump its `vps-portbridge_*_vN` name.

Health: portbridge's image is `FROM scratch`, so its check is
`portbridge -healthcheck` (`vps/portbridge/health.go`). Every RULES port must
be held by the task's PID 1. The check reads the kernel's socket tables
rather than opening a probe connection, so it never sends a fake attacker hit
to a honeypot.

## Secret

`PUBLIC_IP` names the VPS address (the destination of the UDP Community ID),
so it is a secret, created once on a manager from the VPS Compose `.env`
without the value on a command line:

```bash
# on the VPS
sed -n 's/^PUBLIC_IP=//p' /root/vps/.env | tr -d '\n' | docker secret create vps-portbridge_public_ip_v1 -
```

portbridge reads it through `PUBLIC_IP_FILE`.

## Cutover

The public ports have one owner at a time, so the cutover has a gap. Keep it
to the stack's start time.

1. Baseline: probe every public honeypot port (`ss -tlnu` on the VPS lists
   the RULES ports held by `portbridge`) and record `portbridge-v2-*` documents
   over the last 10 minutes.
2. Create the secret (above).
3. Install the merged `vps/docker-compose.yml` on the VPS
   (`/root/vps/docker-compose.yml`, timestamped backup first). Do not run a
   plain `up`.
4. Stop the old services with `docker stop hp-portbridge hp-p0f hp-portbridge-log-maintenance`,
   then run `docker update --restart=no` on all three. They stay as the
   rollback; #4918 is why `restart=no` matters.
5. `ops/swarm/stackctl.py ensure vps-portbridge`.
6. Prove:
   - `portbridge -healthcheck` reports every rule served, and the tasks are
     `healthy` on `vps`.
   - Every public port answers as it did in the baseline.
   - New `portbridge.json` lines carry `os` (p0f) and, for UDP,
     `community_id` (PUBLIC_IP_FILE).
   - `portbridge-v2-*` ingest is back at the baseline rate.

## Rollback

```bash
docker service scale vps-portbridge_portbridge=0 vps-portbridge_p0f=0 vps-portbridge_log-maintenance=0
# on the VPS:
docker update --restart=unless-stopped hp-portbridge hp-p0f hp-portbridge-log-maintenance
docker start hp-p0f hp-portbridge hp-portbridge-log-maintenance
```
