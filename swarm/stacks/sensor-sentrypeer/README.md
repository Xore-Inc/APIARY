# sensor-sentrypeer (#3593, phase 6)

> `stack.yml` is generated from `addons/sentrypeer/addon.yaml`, which also owns the image digest
> (#4112). Edit the manifest and run `scripts/apiary addon render`
> ([docs/addons/EXAMPLE.md](../../../docs/addons/EXAMPLE.md)).

The SIP and VoIP honeypot `hp-sentrypeer` (SentryPeer) as a swarm stack pinned
to the homeserver (`node.labels.sensor == true`). It publishes host port
5070 on both tcp and udp in `mode: host` (container 5060; SentryPeer's
listener is hardcoded to 5060). From the VPS, portbridge forwards public 5070
tcp and udp to `10.8.0.2:5070`, without a PROXY header (SIP has none).

The image is the GHCR build of the same source as the Compose service
(`arcane/home/honeypot-sentrypeer/sentrypeer`), pinned by digest from the
`image-digests` manifest of Containers run 46406383429 (`main` 2c89a92a). The
SIP database is the existing Compose volume `honeypot-sentrypeer_sentrypeer-db`,
referenced as external, so the history carries over.

## Cutover

1. `home-swarm-host-guard` is active with `tcp 5070` and `udp 5070` in
   `/etc/apiary/homeserver-swarm-host-ports.txt`.
2. Stop the Compose service and keep the container as the rollback copy:
   `docker stop hp-sentrypeer` on the homeserver.
3. `ops/swarm/stackctl.py ensure sensor-sentrypeer` (creation deploys).
4. Prove:
   - the task runs on `supermicro`, `healthy`;
   - a SIP OPTIONS request through the VPS (public 5070, tcp and udp) lands in
     `honeypot-v2` with a public `honeypot.src_ip`;
   - from the LAN, `nmap -Pn -p 5070 <homeserver LAN address>` is `filtered`
     and the guard's LOG/DROP counters for 5070 increase.

## Rollback

```bash
ops/swarm/stackctl.py pause sensor-sentrypeer   # scale to 0, GitOps gate closed
# on the homeserver:
docker start hp-sentrypeer
```

`stackctl.py remove sensor-sentrypeer --yes` deletes the stack and its sync once
the Compose service is serving again.
