# sensor-citrix (#3593, phase 6)

> `stack.yml` is generated from `addons/citrix-honeypot/addon.yaml`, which also owns the image digest
> (#4112). Edit the manifest and run `scripts/apiary addon render`
> ([docs/addons/EXAMPLE.md](../../../docs/addons/EXAMPLE.md)).

The Citrix ADC / NetScaler Gateway decoy `hp-citrix-honeypot` as a swarm stack
pinned to the homeserver (`node.labels.sensor == true`). It publishes host
port 443/tcp in `mode: host` (container 443). From the VPS, portbridge forwards
public 4443 to `10.8.0.2:443` with a PROXY header, as before.

The image is the GHCR build of the same source as the Compose service
(`arcane/home/honeypot-citrix-honeypot/citrix-honeypot`), pinned by digest from
the `image-digests` manifest of Containers run 46406383429 (`main` 2c89a92a).

## Cutover

1. `home-swarm-host-guard` is active with `tcp 443` in
   `/etc/apiary/homeserver-swarm-host-ports.txt`.
2. Stop the Compose service and keep the container as the rollback copy:
   `docker stop hp-citrix-honeypot` on the homeserver.
3. `ops/swarm/stackctl.py ensure sensor-citrix` (creation deploys).
4. Prove:
   - the task runs on `supermicro`, `healthy`;
   - a request through the VPS (public 4443, portbridge) lands in `honeypot-v2`
     with a public `honeypot.src_ip`;
   - from the LAN, `nmap -Pn -p 443 <homeserver LAN address>` is `filtered`, and
     the guard's LOG/DROP counters for 443 increase.

## Rollback

```bash
ops/swarm/stackctl.py pause sensor-citrix   # scale to 0, GitOps gate closed
# on the homeserver:
docker start hp-citrix-honeypot
```

`stackctl.py remove sensor-citrix --yes` deletes the stack and its sync once the
Compose service is serving again.
