# sensor-conpot (#3593, phase 6; #3587 phase A)

> `stack.yml` is generated from `addons/conpot/addon.yaml`, which also owns the image digest
> (#4112). Edit the manifest and run `scripts/apiary addon render`
> ([docs/addons/EXAMPLE.md](../../../docs/addons/EXAMPLE.md)).

The base Conpot persona `hp-conpot` (template `s7_200`) as a swarm stack pinned
to the homeserver (`node.labels.sensor == true`), publishing in `mode: host`
the same host ports Compose bound on `10.8.0.2`: 102, 502 and 44818/tcp, and
623, 47808 and 19161/udp (container 161). From the VPS, portbridge forwards
public 102/502/44818 there with a PROXY header (the image's gevent shim parses
it) and 161/623/47808 udp without one; the rules don't change. The image is the
GHCR build of the same source as the Compose service
(`arcane/home/honeypot-conpot/conpot`), pinned by digest from the
`image-digests` manifest of a `main` Containers run, like the five persona
stacks.

This was the last Compose sensor without a recorded exception. It was held
because its ports are low or shared (#3769); since #3805 the guard drops only
DNATed flows, so listing these ports no longer touches container-to-container
traffic, and no other service on the homeserver binds them.

## Cutover

1. `home-swarm-host-guard` is active with `tcp 102`, `tcp 502`, `tcp 44818`,
   `udp 623`, `udp 47808` and `udp 19161` in
   `/etc/apiary/homeserver-swarm-host-ports.txt` (install the list from `main`,
   backup first, under a rollback timer).
2. Stop the Compose service (keep the container as the rollback):
   `docker stop hp-conpot` on the homeserver.
3. `ops/swarm/stackctl.py ensure sensor-conpot` (creation deploys).
4. Prove:
   - the task runs on `supermicro`, `healthy`;
   - an S7comm or Modbus request through the VPS (public 102/502) appears in
     `honeypot-v2` (`log.file.path` ending in `enriched/conpot.json`) with the
     prober's public address in `honeypot.src_ip`;
   - from the LAN, `nmap -Pn -sS -p 102,502,44818` and
     `nmap -Pn -sU -p 623,47808,19161` against the homeserver LAN address show
     `filtered` / `open|filtered`, and the guard's LOG/DROP counters for those
     ports increase.

## Rollback

```bash
ops/swarm/stackctl.py pause sensor-conpot   # scale to 0, GitOps gate closed
# on the homeserver:
docker start hp-conpot
```

The Compose service keeps `profiles: ["legacy"]`, so a plain `up` or an Arcane
sync of `honeypot-conpot` doesn't recreate it next to the stack;
`docker compose --profile legacy up -d conpot` does, with the same binds.
