# sensor-cisco-asa (#3593, phase 6)

> `stack.yml` is generated from `addons/cisco-asa-honeypot/addon.yaml`, which also owns the image digest
> (#4112). Edit the manifest and run `scripts/apiary addon render`
> ([docs/addons/EXAMPLE.md](../../../docs/addons/EXAMPLE.md)).

The Cisco ASA WebVPN and IKE decoy `hp-cisco-asa-honeypot` as a swarm stack
pinned to the homeserver (`node.labels.sensor == true`). It publishes host
ports 8443/tcp (WebVPN, container 8443) and 500/udp (IKE, container 500) in
`mode: host`. From the VPS, portbridge forwards public 8443 (TCP, PROXY
header) and public 500/udp (plain UDP relay) to `10.8.0.2`.

The image is the GHCR build of the same source as the Compose service
(`arcane/home/honeypot-cisco-asa-honeypot/cisco-asa-honeypot`), pinned by
digest from the `image-digests` manifest of Containers run 46406383429 (`main`
2c89a92a). Re-pinned to sha256:2e16822b (`sha-f3b56b2`, #3983: escaped quotes and
custom credential headers redacted before the event is written).
Re-pinned to sha256:7b799d02 (`sha-435300f`, #4150: X-Anyconnect-Platform kept
in events, credentials still redacted).

## Cutover

1. `home-swarm-host-guard` is active with `tcp 8443` and `udp 500` in
   `/etc/apiary/homeserver-swarm-host-ports.txt`.
2. Stop the Compose service and keep the container as the rollback copy:
   `docker stop hp-cisco-asa-honeypot` on the homeserver.
3. `ops/swarm/stackctl.py ensure sensor-cisco-asa` (creation deploys).
4. Prove:
   - the task runs on `supermicro`, `healthy`;
   - a request through the VPS (public 8443, portbridge) and a UDP IKE probe
     through the VPS (public 500) land in `honeypot-v2` with a public
     `honeypot.src_ip` on the TCP side;
   - from the LAN, `nmap -Pn -p 8443 <homeserver LAN address>` is `filtered`,
     and the guard's LOG/DROP counters for 8443 increase.

## Rollback

```bash
ops/swarm/stackctl.py pause sensor-cisco-asa   # scale to 0, GitOps gate closed
# on the homeserver:
docker start hp-cisco-asa-honeypot
```

`stackctl.py remove sensor-cisco-asa --yes` deletes the stack and its sync once
the Compose service is serving again.
