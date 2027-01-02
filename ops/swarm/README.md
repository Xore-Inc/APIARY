# Swarm phase 1: host state, rollout and runbooks (#3589)

**Status (2026-10-31).** The three nodes form one swarm on the WireGuard hub addresses, and **all three are managers** (applied 2026-10-10 with two managers; the VPS was promoted on 2026-10-19 and the homeserver rejoined on 2026-10-23 after the #3708 `/var` loss, [#3712](https://github.com/Xore-Inc/APIARY/issues/3712)):

| Node | Swarm role, address | Availability | Labels | WireGuard | Firewall zone `apiary-swarm` |
|---|---|---|---|---|---|
| homeserver (`supermicro`) | manager, `10.8.0.2` | `Active` since #3722 (`Pause` only while it is rebuilt) | `role=manager edge=false sensor=true gpu=true storage=true` | `wg0` hub spoke (peer VPS), `wg-fibre` `10.8.1.1`, `wg-lan` `10.8.2.1` | `ens9f1`, `wg0`, `wg-fibre`, `wg-lan`; `DOCKER-USER` hub policy (`home-wg-forward`) |
| precision | manager, `10.8.0.3` | `Active` | `role=manager edge=false sensor=false gpu=false storage=true` | `wg0` hub spoke (peer VPS), `wg-fibre` `10.8.1.2`, `wg-lan` `10.8.2.2` | `ens1f1`, `wg0`, `wg-fibre`, `wg-lan` |
| VPS (hostname `localhost`) | manager, `10.8.0.1` | `Active` | `role=worker edge=true sensor=false gpu=false storage=false` | `wg0` hub (peers homeserver, precision) | `wg0` |

The leader moves between the three; read it from `swarm-membership.sh status`. Raft keeps quorum with any **one** manager down; losing two stops scheduling and updates (running tasks continue) until the [quorum recovery runbook](#runbook-lost-quorum) is run.

**Placement, not availability, keeps work off the homeserver (#3722).** A `pause` node rejects the network-attachment tasks of its own Compose containers, so Ollama and Galah could not join the `galah-broker_*` overlays while the homeserver was paused, and no stack pinned to it (sensors, GPU, the #3579 gateway) could schedule. Every service therefore states its homeserver placement, and `scripts/check-swarm-stacks.py` enforces it: `node.labels.sensor == false` keeps it off, a `sensor == true`/`gpu == true` constraint pins it there, or the deploy labels `apiary.homeserver: allow` plus a reason let it spread there (the canary and the Galah broker).

The `role` label is a placement label, not the raft role. The VPS keeps `role=worker` on purpose: every stack constraint uses `node.labels.role == manager`, so its manager status puts no workload on the edge host. The accepted trade-off (the internet-facing host holds the raft store, the cluster CA and every swarm secret; autolock is still off) is recorded on [#3589](https://github.com/Xore-Inc/APIARY/issues/3589#issuecomment-6256193293).

The decisions, flow matrix, MTU budget and failure modes are in [docs/SWARM-NETWORK.md](../../docs/SWARM-NETWORK.md). GPU scheduling (phase 7, design only) is in [docs/SWARM-GPU.md](https://github.com/Xore-Inc/apiary-analysis/blob/main/docs/SWARM-GPU.md).

## What lives where

Keys, preshared keys, join tokens, the VPS public endpoint and the homeserver LAN address never enter git. Templates carry `REPLACE_WITH_*` placeholders that are rendered **on the host**, with keys read from root-only files and not passed on a command line.

| Repo file | Host path | Hosts |
|---|---|---|
| `hosts/*-wg-fibre.conf.example`, `hosts/*-wg-lan.conf.example` | `/etc/wireguard/wg-fibre.conf`, `wg-lan.conf` (0600), `wg-quick@wg-fibre`/`@wg-lan` enabled | homeserver, precision |
| `hosts/precision-wg0.conf.example` | `/etc/wireguard/wg0.conf`, `wg-quick@wg0` enabled | precision |
| `hosts/hub-peers.txt` | the VPS hub spoke list (name, hub address); `scripts/install-vps.sh` renders one `wg0.conf` `[Peer]` per line (#3619). Keys: `/etc/wireguard/<name>.pub` and `<name>.psk` (0600) | VPS |
| `vps-hub-peer.sh` | `/usr/local/libexec/apiary-vps-hub-peer`; `add` adds a spoke live and to `wg0.conf` (and keeps its keys in `/etc/wireguard/<name>.pub`/`.psk`); `render` prints the `[Peer]` blocks for `install-vps.sh` | VPS |
| `peer-route.sh`, `peer-route.service` | `/usr/local/libexec/apiary-swarm-peer-route`, `/etc/systemd/system/peer-route.service` (enabled) | homeserver, precision |
| `hosts/homeserver.env`, `hosts/precision.env` | `/etc/apiary/swarm-peer.env` | homeserver, precision |
| `../firewall/swarm-plane.sh`, `../firewall/hosts/*.env` | env rendered to `/etc/apiary/swarm-plane.env` (precision: `REPLACE_WITH_HOMESERVER_LAN_IP` filled in); every host has `SWARM_MANAGER=1` | all three |
| `../firewall/home-wg-forward.{sh,service}`, `../firewall/hosts/homeserver-wg-ports.txt` | `/usr/local/libexec/apiary-home-wg-forward`, `/etc/systemd/system/home-wg-forward.service`, `/etc/apiary/homeserver-wg-ports.txt` | homeserver |
| `../firewall/home-uplink-share.{sh,service}`, `../firewall/hosts/homeserver-uplink-share.txt` | `/usr/local/libexec/apiary-home-uplink-share`, `/etc/systemd/system/home-uplink-share.service` (starts with `wg0`), `/etc/apiary/homeserver-uplink-share.txt`; installed by `../firewall/install-host-guards.sh`. Its rate is private: `/etc/apiary/uplink-share.conf` | homeserver |
| `../firewall/home-swarm-host-guard.{sh,service}`, `../firewall/hosts/homeserver-swarm-host-ports.txt`, `../firewall/hosts/homeserver-swarm-loopback-ports.txt`, `../firewall/hosts/homeserver-swarm-task-hosts.txt` | `/usr/local/libexec/apiary-home-swarm-host-guard`, `/etc/systemd/system/home-swarm-host-guard.service`, `/etc/apiary/homeserver-swarm-host-ports.txt` (#3593), `/etc/apiary/homeserver-swarm-loopback-ports.txt` (#3587), `/etc/apiary/homeserver-swarm-builder-ports.txt` (#3587); installed by `../firewall/install-host-guards.sh` | homeserver |
| `../firewall/home-swarm-host-guard.sh`, `../firewall/precision-swarm-host-guard.service`, `../firewall/hosts/precision-swarm-{host,builder}-ports.txt` | the same guard script, `/etc/systemd/system/precision-swarm-host-guard.service`, `/etc/apiary/precision-swarm-host-ports.txt`, `/etc/apiary/precision-swarm-builder-ports.txt` (#3587); installed by `../firewall/install-host-guards.sh` | precision |
| `scripts/github-ci-runner/registry-mirror-watch.sh`, `ci-mirror-watch.{service,timer}` | `/usr/local/libexec/apiary-ci/registry-mirror-watch.sh`, `/etc/systemd/system/` (the CI mirror stacks, #3587) | homeserver, precision |
| `nm-profiles.sh`, `hosts/homeserver.nm`, `hosts/precision.nm` | NetworkManager profiles (LAN, fibre, MTU 9000, metrics, zones); placeholders from `/etc/apiary/host.env` | homeserver, precision |
| `hosts/precision-multihome.conf` | `/etc/sysctl.d/90-apiary-multihome.conf` | precision |
| `hosts/arcane-fibre-tunnel.service` | `~xore/.config/systemd/user/arcane-fibre-tunnel.service` (user unit, linger on) | precision |
| `hosts/homeserver-arcane-authorized_keys.fragment` | one line of `~xore/.ssh/authorized_keys` | homeserver |
| `hosts/precision-fstab.fragment` | `/etc/fstab` lines (XFS volume and three bind mounts) | precision |
| `hosts/precision-runners.txt` | runner units from `scripts/github-ci-runner/install-ci-runner.sh`, registry mirror: the stack `ci-mirror-precision` (#3587) | precision |
| `overlay-attach.py`, `apiary-overlay-attach.service`, `hosts/homeserver-overlay-attach.txt`, `hosts/vps-overlay-attach.txt` | `/usr/local/libexec/apiary-overlay-attach`, `/etc/systemd/system/apiary-overlay-attach.service` (enabled, `WantedBy=docker.service`), the host's list as `/etc/apiary/overlay-attach.txt` (#3837) | homeserver, VPS (installed by `install-vps.sh`, step `overlay-attach`, #3844) |
| `swarm-membership.sh` | runs on the admin workstation (SSH aliases `homeserver`, `precision`, `vps`) | swarm |
| `scripts/install-vps.sh` (`live-restore: false`) | `/etc/docker/daemon.json` | VPS |

homeserver's strict `rp_filter` on `ens9f0`/`eno1` comes from the distribution default (`/usr/lib/sysctl.d/50-redhat.conf`), not a site file. It is what drops spoofed fibre or hub sources arriving on the LAN. `wg-fibre`/`wg-lan` set loose mode in their `PostUp`, because the peer hub `/32` moves between them on failover and `AllowedIPs` already rejects spoofed sources.

Check for drift at any time: `nm-profiles.sh check hosts/HOST.nm`, `swarm-plane.sh status /etc/apiary/swarm-plane.env`, `swarm-membership.sh status`. Compare `/etc/apiary/swarm-plane.env` with the repo env on each host (the only expected difference is precision's filled-in `WG_LAN_PEER`).

`swarm-plane.sh apply` only adds and removes rules of the shapes it emits (the swarm ports, ESP, peer SSH, ICMP, its logged drops). Any other rule in `apiary-swarm` is kept and listed by `apply` and `status` as **unmanaged**. Today that is one hand-added rule on the homeserver, `10.8.0.0/24 → 3552/tcp` (Arcane). It is redundant: Arcane is a Docker-published port on `10.8.0.2:3552`, so hub traffic to it is DNATed and allowed by `home-wg-forward` in `DOCKER-USER`, never by this `INPUT` zone. Until #3712 the script treated every rule in the zone as its own and deleted that one on 2026-10-23.

## Runbook: Compose DNS after swarm membership changes (#3621)

`docker swarm leave` can erase Docker's embedded DNS records for containers on
local user-defined bridge networks. That stopped `hp-filebeat` from resolving
`elasticsearch` and halted ingest during the #3589 re-init. `swarm-membership.sh`
now runs `container-dns.sh rejoin` on each host after a leave and again after
re-init/join; its dead-man copy includes the DNS script. The check uses the
host's network namespace tools, so containers need no diagnostic packages.

For a manual membership change outside that script, run this on each affected
host after `swarm leave` or re-init (from the admin workstation):

```bash
ssh homeserver sudo -n bash -s -- check < ops/swarm/container-dns.sh
ssh homeserver sudo -n bash -s -- rejoin < ops/swarm/container-dns.sh
ssh homeserver sudo -n bash -s -- check < ops/swarm/container-dns.sh
```

Replace `homeserver` with `precision` or `vps` as needed. `check` is read-only;
`rejoin` restarts only Compose containers whose own name fails a direct query
to `127.0.0.11` on a user-defined bridge network. It handles
`hp-elasticsearch` before consumers. A nonzero exit means DNS is still broken:
inspect the named container and network, then repeat the check. Before and
after a membership change, confirm `getent hosts elasticsearch` in
`hp-filebeat`, rising `honeypot-v2*` count with a fresh public `source.ip`,
Arcane environments online, runners online, and healthy containers.

The 2026-10-11 read-only sweep found three pre-existing misses in unrelated
containers: `pentagi-ollama-embedding`, `pgexporter`, and `technitium-dns`.
They were left running; the next rejoin will repair their records.

## Runbook: Compose containers on swarm overlays after a dockerd restart (#3837)

dockerd restores every container with a restart policy before its swarm part is up. A Compose container whose networks include an attachable swarm overlay (`hp-tanner` on `sensor-snare_decoy`, `hp-tftp-relay` on `sensor-dionaea_decoy`, `hp-galah` and `ghidra-ollama-1` on the `galah-broker_*` overlays) fails that start with `could not find a network matching network mode ...` and dockerd never retries it. Which ones lose depends on whether a local swarm task created the overlay first, so a restart can leave any of them down (2026-11-13: two after a dockerd restart, three after a reboot).

`apiary-overlay-attach.service` finishes the restore. It is pulled in by `docker.service` and ordered after it, with no `Before=`; `Type=exec` makes it active at once, so nothing waits for it and it cannot close a boot ordering cycle (#3742, #3839). It waits for swarm `active`, then starts each listed container that is not running, has restart policy `always`/`unless-stopped` and a `State.Error`, i.e. one dockerd tried and failed to start. A container stopped on purpose has no `State.Error` and stays down (the `hp-galah` rollback, `ghidra-ollama-1` while the benchmark has the GPU). If a start fails because the overlay is not on this node yet, it attaches a throwaway `docker run --rm --pull never` anchor (busybox, read-only, no capabilities) to each of the container's overlays, retries, and removes the anchors: the #3722 dance without a swarm service. `--rm` means no stopped non-compose container is left for `hp-docker-hygiene` to prune (#3841). It retries every 10 s for 15 min, then every 5 min, and warns about any unlisted compose container that failed on a network. A listed container that runs without one of its overlays is logged as `ERROR ... running without ...`: a start that fails after its endpoints were created (seen with a port conflict, 2026-11-14) drops the overlay from the container's saved networks, and later starts succeed without it. That needs `compose up -d --no-deps --force-recreate <service>`, not a `docker start`.

The list is the one place that names these containers: `hosts/homeserver-overlay-attach.txt` (and `hosts/vps-overlay-attach.txt` for the VPS OIDC proxies on `edge-*_gw`). `scripts/tests/test_3837_overlay_attach.py` fails when a compose file joins a swarm stack overlay that the host's list does not name.

```bash
sudo install -m 0755 ops/swarm/overlay-attach.py /usr/local/libexec/apiary-overlay-attach
sudo install -m 0644 ops/swarm/hosts/homeserver-overlay-attach.txt /etc/apiary/overlay-attach.txt
sudo install -m 0644 ops/swarm/apiary-overlay-attach.service /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now apiary-overlay-attach.service
sudo python3 -I /usr/local/libexec/apiary-overlay-attach status /etc/apiary/overlay-attach.txt
journalctl -u apiary-overlay-attach -b   # what the last restore did
```

After maintenance, start listed containers deliberately (no `State.Error` gate): `sudo python3 -I /usr/local/libexec/apiary-overlay-attach start /etc/apiary/overlay-attach.txt hp-tanner hp-tftp-relay`.

**D2 (`apiary-es`, #3582).** Elasticsearch is not put on the overlay in `honeypot-elk/compose.yml`: that would make `hp-elasticsearch`, and with it the whole pipeline, depend on this race. Instead the list carries `connect hp-elasticsearch apiary-es elasticsearch` (commented out until the overlay exists). The service attaches ES after it runs, re-attaches after a Compose recreate, and disconnects it on stop (`ExecStop`, also when dockerd stops, via `PartOf=`), so the endpoint is never in the container's saved config when dockerd next restores it. Enabled in phase 9 leg A (#3596): `apiary-es` was created by hand once (`docker network create --driver overlay --attachable --internal --opt encrypted --opt com.docker.network.driver.mtu=1310 --subnet 10.200.101.0/24 apiary-es`), the line is active, and the unit was restarted; the running ES was attached with no restart. Swarm stacks reach ES as `elasticsearch` on it (the kibana stack). Retired at the Elasticsearch move (phase 9 leg D): ES is now the `elasticsearch` stack on this overlay, and the list carried `start hp-elasticsearch-shim apiary-es` instead (the Compose side's shim). Since #4892 that line is gone too: the shim is a stopped rollback copy, and every Compose and host client joins `apiary-es` itself (`swarm/stacks/elasticsearch/README.md`).

## Stacks under Arcane GitOps (#3590)

Copy [`swarm/template/stack.yml`](../../swarm/template/stack.yml) to
`swarm/stacks/<name>/stack.yml`. The directory name is the stack name. Put
non-secret files in that directory's `configs/`; use a versioned external
config name (`<base>_vN`) and `x-apiary-file` for each. `stackctl.py` creates
the immutable config from the exact commit being deployed. Do not use `file:`:
Arcane prunes the configs it creates after an update, leaving rollback unable
to start the previous task. Use digest-pinned images from the #3597 manifest.

Every overlay a stack defines pins its subnet (`ipam.config: [{subnet: 10.200.N.0/24}]`), a free /24 inside the fleet pool `10.200.0.0/16` (`10.200.0.0/24` is ingress). The lint checks the range and uniqueness across stacks. Since the 2026-10-19 force-new-cluster the allocator ignores the configured pool and hands out `10.0.x` (#3763). Taken: `.1` canary, `.2`/`.3` galah-broker back/front, `.4` free (dashboard-sessions' former `session` overlay, removed in phase 9 leg C), `.5` sensor-dicompot, `.6` free (edge-unsloth until #4072), `.7` sensor-dnp3, `.8` free (edge-revdeck until #4152), `.9` sensor-endlessh, `.10` sensor-http, `.11` sensor-sonicwall-sma, `.12` edge-evebox, `.13` edge-arkime, `.14` edge-tanner, `.15` edge-kibana, `.16` sensor-conpot-guardian, `.17` sensor-conpot-iec104, `.18` sensor-conpot-kamstrup, `.19` sensor-conpot-s7-1200, `.20` sensor-conpot-s7-1500, `.21` sensor-hellpot, `.22` sensor-api-honeypot, `.23` sensor-rdp, `.24` sensor-cowrie, `.25` sensor-mailoney, `.26` sensor-elasticpot, `.27` sensor-galah, `.28` sensor-dionaea (attachable: hp-tftp-relay joins), `.29` sensor-snare (attachable: hp-tanner joins), `.30` llm (attachable, alias `ollama`: hp-apiary-backend, ghidra-ollama-loopback-1 and the galah broker join, #3594), `.31` kibana `front` (not internal: it carries the host-mode port, #3596), `.32`/`.33` keycloak `data` (internal: Keycloak and its Postgres) / `egress` (not internal: Keycloak's host-mode port and outbound mail, #3596), `.34` dashboard-sessions `store` (internal, attachable: only the dashboard's `oidc-sessions-relay` joins, #3596), `.35` canarytokens-redis `store` (internal, attachable: only `hp-canarytokens-redis-relay` joins, #3596), `.36` tanner-redis `store` (internal, attachable: only `hp-tanner-redis-relay` joins, #3596). `.37` sensor-cisco-asa (#3593). `.38` sensor-sentrypeer (#3593). `.39` sensor-citrix (#3593). `.40` sensor-multipot (#3593). `.41` sensor-beelzebub (#3593). `.42` sensor-dns-honeypot (#3593). `.43` sensor-conpot (#3593). `.44` honeyfs-implant `api` (#3593). `.45`/`.46`/`.47` tanner `local` / `phpox` (internal) / `sandbox` (internal, attachable: only `hp-tanner-docker` joins, as `tanner_docker`) (#4838). `.48` payload-analysis `isolated` (internal) (#4806). `.49` canarytokens `canary` (#4839). `.50`/`.51`/`.52` utilities `proxy` (internal) / `isolated` (internal) / `egress` (#4806). `.53` free (init `isolated`, dropped with the init jobs, #4910), `.54` init `egress` (#4806). `.55`/`.56`/`.57` elk `front` / `metrics` (internal, attachable: only `hp-filebeat-relay` joins) / `isolated` (internal) (#4806). `.58` vps-suricata `isolated`, `.59` vps-portbridge `isolated`, `.60`/`.61`/`.62` vps-edge `proxy` / `dashboard` / `traefik-gw` (attachable), `.63`–`.66` edge-kibana / edge-evebox / edge-arkime / edge-tanner `front` (internal, attachable) (#3595). `.67` auth-events-worker `egress` (encrypted), `.68`/`.69` backend-workers `isolated` / `adapter` (internal), `.70` backend-api `egress`, `.71` ghidra `analysis` (#4974), `.72` cape-mongo `db` (#3587), `.73`/`.74` llm-bench `isolated` (internal) / `front` (#3587), `.75`/`.76` ci-mirror-homeserver / ci-mirror-precision `egress` (#3587), `.77` backend-api `alerts` (internal: the API, the worker and Alertmanager) / `.78` alertmanager `egress` (only for the mail server) (#4477), `.81` document-pages `isolated` (internal) (#4726), `.100` host-gateway `host` (internal, encrypted, not deployed), `.101` the D2 overlay `apiary-es`, `.102` backend-api `bff` (internal, attachable, encrypted), `.103` dashboard `front` (not internal: the host-mode port 19092 and the OIDC issuer) (#3592). To move a live stack onto a new subnet: `stackctl remove --yes`, then `ensure` (a deploy never modifies an existing network); disconnect any non-swarm container from an attachable overlay first, or the network survives the removal and keeps its old subnet.

Each secret is an external `<base>_vN`, created out of band from stdin. Services
read it through a `_FILE` variable pointing into `/run/secrets/`; values and
value files never enter git. Rotate by creating `_v(N+1)`, changing the stack
file to reference it, merging, and deploying. Keep the old secret through the
next version so a rollback can still start.

The block `10.200.100.0/24`-`10.200.119.0/24` is reserved for the #3579 BFF split, outside the sequential subnet count: `.100` host-gateway (`host`), `.101` the D2 overlay `apiary-es` (the elasticsearch stack, alias `elasticsearch`; Compose one-shots and host tools' throwaway containers join it directly since #4892; the shim it replaced is a stopped rollback copy), `.102` backend-api `bff` (the dashboard attaches).

```bash
python3 scripts/check-swarm-stacks.py
python3 scripts/check-swarm-images.py stacks
ops/swarm/stackctl.py secret create app_token_v1 < /path/to/private/value
ops/swarm/stackctl.py ensure --dry-run
ops/swarm/stackctl.py ensure <name>  # creation deploys immediately
ops/swarm/stackctl.py list
ops/swarm/stackctl.py deploy <name>  # after a later merge
ops/swarm/stackctl.py status <name>
```

`ensure` owns one Arcane sync per stack: `targetType=swarm_stack`, branch
`main`, `composePath=swarm/stacks/<name>/stack.yml`, directory sync, manual
deployment. Merging alone does not deploy. A successful Arcane sync only means
the spec was submitted; `deploy` waits for service convergence and exits 3 on
automatic rollback. Every service has a healthcheck, `restart_policy`,
`update_config.failure_action=rollback`, and `rollback_config.failure_action=pause`.
Use `stop-first` for host-published sensor ports so two tasks never contend
for the port; the update monitor must outlast health detection.

If a rollout fails, inspect `status` and the Arcane sync, then use
`ops/swarm/stackctl.py rollback <name>` (below). Revert the bad Git commit and
deploy the reverted stack before another sync can reapply it. Keep current and previous config versions with
`ops/swarm/stackctl.py prune <name> --keep 2`; it reads Docker's previous service
spec through the manager and refuses to prune if that check fails. Remove an
old secret only after it is no longer a rollback target.
`ops/swarm/stackctl.py remove <name> --yes`
deletes the sync, scales the services to 0 and waits until their tasks have
exited (Arcane's delete answers 500 on a task still in its stop grace period,
#3884), then deletes the stack, overlays it left behind and stack-owned configs;
secrets require separate `secret rm NAME` after checking other users.

**Which version runs, and the way back** (#5112). Every `deploy`, first `ensure` and
`rollback` leaves a record: an immutable swarm config `apiary-deploy.<stack>.<number>` that no
service uses, readable from every admin machine and through Arcane's config list
(label `apiary.deploy-record=<stack>`). It holds:

| Field | |
|---|---|
| `number`, `at`, `account`, `action`, `result` | who did what and when; `ok`, `failed`, `rolled_back`, `interrupted`, `not waited for` |
| `repository`, `path`, `branch`, `follows` | where the stack file is from; `follows` is `newest`, `approved` or a branch |
| `approved`, `wanted`, `observed` | the commit this repository approves, the one that was to be deployed, the one Arcane deployed |
| `platform` | the commit of this repository that `stackctl` ran from |
| `sync`, `schema` | Arcane's sync as it was after the run; version of this format, and another one is refused |
| `manifest_sha256`, `configs` | hash of the stack file and of each config |
| `services`, `secrets` | per service its image with digest, config and secret names, and a hash of its definition; secrets by name only |
| `restorable`, `why`, `restores` | whether a rollback can use it, why not, and the record it went back to |

A `deploy` exits 1 when a service, image, config, secret or environment variable is not what the
stack file says, also if every service is healthy.

No value of an environment variable or a secret is in it, and no hash of one. A record is only
`restorable` after every service was compared with the stack file. Before a deploy, `stackctl`
also records what runs already when no record describes it. The ten newest records of a stack
stay, and always the last three versions to go back to.

- `status <name>` shows the version that runs beside the approved and the newest one.
- `history <name>` lists the records.
- `rollback <name>` puts the whole stack back to the good version before the one that runs: it
  hands Arcane the recorded stack file, creates configs that were pruned again from git, and
  compares images, configs, secrets and environment afterwards. If a config, a secret or the
  file is not what was recorded, it names it and changes nothing. `--to N` picks a record,
  `--dry-run` shows the choice. A second `rollback` goes further back, never forward.
- `rollback <name> -s <service>` (or `--previous-spec` for each service) uses the one earlier
  version the swarm keeps of a service. That is gone after a second deploy, a restart from the
  services page or a repaired reservation; then it is refused. A stack without any record
  goes back this way too, and says so.

Who ran what, with the result, is also in `~/.local/state/apiary/swarm-pause/record.log` on the admin
machine. `ops/swarm/test-stackctl-swarm.py` tries all of this on a throwaway swarm with a real
Arcane; run it before a change to `stackctl.py` is merged.

**Arcane behaviour these commands work around** (#3626; read in the source of
v3.4.2 on 2026-12-22, live version v3.4.1; check again with a new major version):

- The clone directory is relative by default, which breaks `file:` configs of a
  single-file sync. Every stack sync therefore uses `syncDirectory: true`.
- A deploy removes the stack's managed configs and secrets that the new version
  no longer names, so a rollback would miss them. Ours are `external: true`,
  created by `stackctl` and removed only by `prune` and `remove`.
- A sync follows a branch and nothing else: a tag, a full ref or a commit fails
  (tried with v3.4.1). Hence the marks in [MODULES.md](../../docs/MODULES.md).
- Editing a stack's stored source (`PATCH .../swarm/stacks/<name>/source`) keeps the running
  image when only the digest changed, and reports success. `rollback` uses
  `POST .../swarm/stacks`, the request a sync makes itself.
- A sync that is already running finishes even when its record is deleted or
  `autoSync` is switched off. `pause` and `remove` watch for that.

Pause uses `ops/swarm/stackctl.py pause <name>` / `resume`: the GitOps gate
closes first, tasks scale to 0, and a quiet window catches in-flight syncs
that try to restore replicas. See [the pause procedure](../../docs/OPERATIONS.md#pausing-decoys-to-free-the-host-3135-3590).
For node maintenance use [drain](#runbook-node-maintenance-drain--work--active),
then restore the node's recorded availability.

## What stays Compose: decided exceptions (#3587)

Every APIARY Compose project becomes a stack (#3587) except these, each
decided by Xore. Nothing else is an exception; a container that seems hard to
stack is a question on #3587, not a silent exception.

| What | Defined in | Why it stays Compose | Decided |
|---|---|---|---|
| The Arcane manager `hp-arcane` and the Arcane edge agents (`arcane-edge-agent`) | `docker-compose.arcane.yml`, `ops/arcane-agent/compose.yml` | They are the deploy control plane that submits every stack. As a stack, a failed stack deploy or a swarm outage would take down the tool that repairs it. Permanent. | 2026-12-20 |
| Sandbox per-run containers: what a detonation starts and removes again, such as the `docker run --rm` helpers of [`sandbox/windows/orchestrate/`](https://github.com/Xore-Inc/apiary-sandbox/tree/main/sandbox/windows/orchestrate) | created at run time by the sandbox workers and orchestrators | Short-lived by design, created and removed per run. A swarm service is the wrong shape for that. The sandbox workers are host units, not containers; the long-running gateways are the next row. | 2026-12-20 |
| The long-running sandbox gateways: `sbx-windows-dhcp`, `sbx-windows-inetsim`, `sbx-cape-dhcp`, `sbx-cape-inetsim`, `sbx-ghosts-dhcp` | [`sandbox/windows/setup/windows-gateway.compose.yml`](https://github.com/Xore-Inc/apiary-sandbox/blob/main/sandbox/windows/setup/windows-gateway.compose.yml), [`sandbox/cape/cape-inetsim.compose.yml`](https://github.com/Xore-Inc/apiary-sandbox/blob/main/sandbox/cape/cape-inetsim.compose.yml), [`sandbox/ghosts/ghosts-gateway.compose.yml`](https://github.com/Xore-Inc/apiary-sandbox/blob/main/sandbox/ghosts/ghosts-gateway.compose.yml) | They answer DHCP, DNS and fake internet services at fixed addresses on the libvirt bridges of the detonation VMs (`virbr-sandbox`, `virbr-cape`, `virbr-ghosts`). A swarm service gets neither a fixed address nor that L2 segment, and an overlay would connect the sample network to the swarm. | 2026-12-21 |
| The init one-shots of `honeypot-init` (`hp-log-init`, `hp-elasticsearch-setup`, `hp-arkime-init`, `hp-honeypot-kibana-setup`, `hp-persona-apply`, `hp-snare-clone`) and of `honeypot-elk` (`hp-arkime-pcap-init`), with the two completion markers `hp-init-complete` and `hp-elk-init-complete` | `arcane/home/honeypot-init/compose.yml`, `arcane/home/honeypot-elk/compose.yml` | They run once per install or change, in an order Compose expresses with `depends_on: service_completed_successfully`, which stacks don't have. The markers only keep the Arcane project "running". The recurring jobs of `honeypot-init` are the stack `init`. | 2026-12-21 |
| Technitium DNS (`technitium-dns`) on the homeserver and on hermes | Not in this repository | The fleet's and the LAN's resolver. It has to answer before dockerd's swarm part is up and while the swarm is broken, on port 53 of fixed host addresses. | 2026-12-21 |
| The training and GPU experiment jobs (`train`, `rex86-eval`), and what else [`Xore-Inc/apiary-analysis:docs/SWARM-GPU.md`](https://github.com/Xore-Inc/apiary-analysis/blob/main/docs/SWARM-GPU.md) lists as staying Compose | `Xore-Inc/apiary-analysis:rex86-eval/compose.yml` and the training compose files | Started by hand, run to completion, and need `security_opt` or `ipc: host`, which a service cannot express. | 2026-12-21 |
| Non-APIARY socats on the VPS | the VPS Arcane agent's projects | Not part of APIARY. They are deployed through the VPS Arcane agent, still never by hand. | 2026-12-11 |

## Phase 9: stateful services (#3596)

Plan and decisions: the 2026-11-17 plan and decision comments on #3596. Legs, one at a time: A Kibana, B Keycloak + Postgres, C the valkey/redis stores (Compose apps reach them through a Compose relay on their own bridge), D Elasticsearch.

**Gate G1, Arcane spec fidelity (2026-11-20).** A throwaway stack deployed through `stackctl ensure --branch` (Arcane), inspected in the service spec and in the running task, then removed. Carried: `ulimits` (memlock -1/-1 and nofile; `ulimit -l` unlimited in the task), `stop_grace_period` (120 s in the spec; on removal the task's PID 1 exited 0 from its own SIGTERM trap after 29.8 s, past the 10 s default), `cap_drop: ALL` + `cap_add`, long-syntax tmpfs (size, mode 1777), an external local volume, a read-only bind, `endpoint_mode: dnsrr` (service name = task IP), resources, a host-mode port on a non-internal overlay. Not carried: short-syntax `tmpfs:` (seen on the live `dashboard-sessions`, #3888). **A task whose networks are all internal gets no host-mode port at all**: the spec lists it, nothing listens. `scripts/check-swarm-stacks.py` rejects that shape, so every publishing stateful stack has one non-internal overlay (kibana: `front`). Arcane's stack DELETE returns 500 while a long-grace task still stops and leaves the stack's overlays behind (#3884).

**Leg B, Keycloak + Postgres** (`swarm/stacks/keycloak`): one stack, Postgres `endpoint_mode: dnsrr` on the internal `data` overlay, Keycloak's host-mode 18080 guarded; the public domain comes from `secrets/public-domain` (the entrypoint refuses to start without it); both Compose services under `profiles: [legacy]`, the PGDATA volume `external: true` on both sides. Cutover and rollback: `swarm/stacks/keycloak/README.md`.

**Leg C, the valkey/redis stores.** Each store is its own stack (internal, encrypted, attachable overlay `<stack>_store`, `endpoint_mode: dnsrr`, never a published port). The Compose app keeps its store's name: a relay in the app's own Compose project (read-only socat, `cap_drop: ALL`, 32M) answers as the store's old name on the app's bridge and forwards over the overlay. Only the relay joins the overlay, never the app, and `apiary-overlay-attach` starts it after a dockerd restart (`start` lines in `hosts/homeserver-overlay-attach.txt`), so no app depends on the swarm at boot (#3837). The Compose store stays as the rollback under `profiles: [legacy]`; rollback is: stop the relay, scale the stack to 0, `docker start` the Compose store.
- `dashboard-sessions` (memory-only Valkey; the relay is in Xore-Inc/apiary-dashboard's `compose.honeynet.yml`): `swarm/stacks/dashboard-sessions/README.md`.
- `canarytokens-redis` (AOF + RDB on the reused volume `honeypot-canarytokens_canarytokens-redis-data`; one writer, so stop-first, and the cutover saves and stops the Compose Redis before the scale-up): `Xore-Inc/apiary-sensors:addons/canarytokens/companions/canarytokens-redis/README.md`.
- `tanner-redis` (a memory-only LRU cache; the upstream base image with the Compose build's `redis.conf` as flags): `Xore-Inc/apiary-sensors:addons/tanner/companions/tanner-redis/README.md`.
- Start a relay with `docker compose up -d --no-deps <relay>` (docker:cli bridge) in any project that has `build:` services: an Arcane project sync redeploys and rebuilds those images first (#3891). Cut over 2026-11-20: sessions 22 s, canarytokens 3 min 55 s (a cancelled sync), tanner 9 s.
- A host without the stack (a fresh install) brings these Compose projects up with `--profile legacy` and without the relay (`install-homeserver.sh`), because a relay whose overlay is missing aborts the whole `compose up`.

**Leg D, Elasticsearch** (`swarm/stacks/elasticsearch`): the same digest and environment on the reused volume `honeypot-elk_es-data` (external on both sides), `ulimits.memlock -1` + `IPC_LOCK`, 120 s grace, `start_period` 300 s, `endpoint_mode: dnsrr` on `apiary-es` with alias `elasticsearch`, no published port. The Compose consumers keep `http://elasticsearch:9200`: `elasticsearch-shim` in honeypot-elk (read-only socat) answers under that name on `honeynet` and `honeypot-llm-data` and forwards to `elasticsearch_es:9200`. The Compose `elasticsearch` is the stopped rollback under `profiles: [legacy]`. Cutover and rollback: `swarm/stacks/elasticsearch/README.md`.

**Rules for these stacks.**
- Pinned with `node.hostname == supermicro`; deploy label `apiary.pause: unit`.
- Volumes are the existing local volumes as `external: true`, never copied.
- The first commit has `replicas: 0`. The cutover stops the Compose twin (kept, `profiles: [legacy]`), scales the service to 1, and a follow-up commit records `replicas: 1`. Never two Postgres or two ES on one data path.
- Host-mode ports only, each in `ops/firewall/hosts/homeserver-swarm-host-ports.txt` (the lint enforces it for every homeserver pin, and refuses `mode: ingress` there). Never publish 9200, 6379 or 5432: portbridge forwards those public ports to `10.8.0.2` for the decoys.
- Secrets from files (swarm secrets or read-only binds), never `.env` interpolation (#3790).
- Never publish a homeserver stack's port on tcp 5432, 6379 or 9200, and no short-syntax `tmpfs:` (the lint enforces both).
- Host tools find the running container with `scripts/lib/task-container.sh` (`task_container SWARM_SERVICE COMPOSE_NAME`: swarm task first, Compose name second, refuses two), not a fixed `container_name` (#3885).

## How it was applied (and how to re-apply)

One host at a time. Before **every** network, firewall or swarm change, arm a dead-man and confirm its timer is active. Then change, prove from outside and inside, and only then disarm. Probes after each step: fresh `ssh HOST` from the workstation, `honeypot-v2*` count rising with recent public `source.ip`, Arcane environment `precision` `online`, runners online, `docker node ls` from a manager.

| Dead-man | Host | Restores |
|---|---|---|
| `network-rollback.sh backup` / `arm DIR 10min` → `swarm-net-rollback-3589` | homeserver, precision | `/etc/wireguard`, `wg-quick@*` and `peer-route` state, routes, the Arcane user unit, the `DOCKER-USER` hub policy |
| `swarm-plane.sh backup` / `ROLLBACK_UNIT=fw-rollback-3589 swarm-plane.sh arm DIR 10min` | all | `/etc/firewalld` and NM zone bindings |
| `vps-hub-peer.sh arm PUBKEY 10min` → `vps-hub-peer-rollback-3589` | VPS | removes that one hub peer and restores `wg0.conf`, **without** touching the homeserver peer (no `syncconf` or restart) |
| `swarm-membership.sh arm 10min` → user unit `swarm-membership-rollback-3589` | workstation | phase-0 membership: homeserver sole manager on `10.254.250.1` (`Pause`), precision worker. **Bootstrap only:** it refuses once the swarm has services, configs or secrets (true since phase 4), because a re-init would destroy them. |

Order used on 2026-10-10:
1. `wireguard-tools` on precision.
2. Keys generated on each host (`umask 077; wg genkey`); only public keys and the PSK are piped host to host. Templates are rendered in place.
3. precision, then homeserver: firewall (adds UDP 51821 from the fibre peer in `apiary-swarm` and UDP 51822 from the peer LAN address in `public`), `wg-fibre` and `wg-lan` up, interfaces bound to `apiary-swarm`. MTU proof with `ping -M do` (below).
4. VPS: `vps-hub-peer.sh arm`, then `add` the precision peer (`10.8.0.3/32`, PSK). precision: `wg0` up, `peer-route.service`. Prove that homeserver↔precision hub traffic does not touch the VPS: the VPS precision-peer counters stay flat while precision pings `10.8.0.2`.
5. `swarm-membership.sh managers` (homeserver re-initialised on `10.8.0.2` with the existing `10.200.0.0/16` /24 address pool, `Pause`, ingress MTU 1310; precision joins as manager on `10.8.0.3`).
6. homeserver `wg0` into `apiary-swarm` plus `home-wg-forward`. Then VPS `wg0` into `apiary-swarm` (`SWARM_SSH_PORT=2222`: VPS port 22 is the cowrie honeypot). `check-home-wg-ports.py LIVE_PORTS` must pass first. Watch the `APIARY-WG-IN` DROP counter: it must not grow with normal traffic.
7. VPS: `live-restore` off via `systemctl reload docker` (no container restart; swarm refuses live-restore), then `swarm-membership.sh join-vps` and `labels`. (On 2026-10-10 `join-vps` joined a worker; since #3712 it joins the VPS as a manager, and the VPS env opens TCP 2377 to the two peers first.)
8. `arcane-fibre-tunnel` switched to `xore@10.8.0.2`, after pinning `10.8.0.2` in its `known_hosts` only if its key equals the trusted `10.254.250.1` entry, and adding `10.8.0.3` to the `from=` of its `authorized_keys` line.

### Proofs to repeat after any change

- **MTU**, `ping -M do` (payload = MTU − 28): `wg-fibre` `-s 8892` passes, `-s 8893` → `Message too long`; `wg-lan` `-s 1472`/`1473`; hub `wg0` `-s 1392`/`1393`; raw fibre `-s 8972`.
- **Fibre failover:** on precision, drop all traffic on the fibre inside a dead-man:
  ```sh
  sudo systemd-run --on-active=3min --unit=fibre-cut-rollback-3589 /usr/sbin/nft delete table inet cut3589
  sudo nft -f - <<'EOF'
  table inet cut3589 {
    chain in  { type filter hook input  priority -300; iifname "ens1f1" drop; }
    chain out { type filter hook output priority -300; oifname "ens1f1" drop; }
  }
  EOF
  ```
  Expected: `ip route show exact 10.8.0.2/32` names `wg-lan` within about 3 s, both managers stay `Ready`/`Leader`/`Reachable`, Arcane `precision` stays `online`, and after `nft delete table inet cut3589` the route returns to `wg-fibre` without loss. Measured on 2026-10-10: a 2.7 s gap, and no Raft election.
- **Outside:** `nmap -Pn -sT -sU -p T:2377,7946,U:7946,4789` against the VPS public address and both LAN addresses: TCP `filtered`, UDP `open|filtered`, logged as `apiary-swarm-lan:`.

## Runbook: node maintenance (drain → work → active)

1. Record state: `docker node ls`, `docker node inspect NODE --format '{{.Spec.Availability}}'`, active CI jobs (`gh api repos/Xore-Inc/APIARY/actions/runners`), any running backfill, and the `honeypot-v2*` count.
2. Wait until no CI job or backfill would be cut off. For precision, also stop the runner units if the work restarts Docker.
3. `docker node update --availability drain NODE` (from a manager). Draining moves tasks; it does **not** remove a manager's Raft vote.
4. Do the work. With three managers, one may be down and the other two keep quorum. **Never take two hosts down at once** (that includes rebooting the VPS while precision or the homeserver is down): nothing schedules until quorum returns. A dockerd restart on the VPS also restarts portbridge and the edge containers (no `live-restore`).
5. Restore the recorded availability: all three `active` (the homeserver since #3722; it is `pause` only during its own rebuild).
6. Verify: `docker node ls` from every manager (all `Ready`, one Leader), `wg show` handshakes on the node's tunnels, `ip route show exact 10.8.0.2/32` (or `10.8.0.3/32`) via `wg-fibre`, `peer-route.service` active, Arcane `precision` online, runners online, ingest rising with public `source.ip`.

## Runbook: restart a service

```bash
docker service update --force <stack>_<service>   # on a manager
```

This keeps the pinned digest and lets swarm stop the old task first. Do not use
either Arcane action instead:

- **Force update** on a service drops the digest from the image reference and
  runs whatever the tag points at now. On 2026-12-21 it moved Traefik to an image
  that no commit named (#5005).
- **Restart** on a task's container races with swarm's replacement
  (`swarm/stacks/vps-traefik/README.md`, "Never restart a task's container").

After a restart, the live image must still be the one in the stack file:

```bash
docker service inspect <stack>_<service> --format '{{.Spec.TaskTemplate.ContainerSpec.Image}}'
```

## Runbook: restart after a precision storage migration or reboot

Lesson from #3584: Docker and the runners must never start on empty mountpoints.
1. **Before** starting Docker or runners: compare the storage UUID in `hosts/precision-fstab.fragment` and `/etc/fstab` with `blkid -s UUID -o value /dev/md126p1` (a reinstall can change it). Run `findmnt --mountpoint PATH -o TARGET,SOURCE,FSTYPE` separately for `/var/lib/precision-storage`, `/var/lib/docker`, `/var/lib/github-runners`, and `/var/lib/github-runner-data`. The first must be the XFS volume and the other three binds from `/var/lib/precision-storage/live/*`. If one is missing, **stop**: starting on the root filesystem creates divergent state.
2. Network: `nm-profiles.sh check hosts/precision.nm`; `wg show` for `wg0`, `wg-fibre` and `wg-lan`; `systemctl is-active peer-route.service`; `ip route show exact 10.8.0.2/32` via `wg-fibre`; `firewall-cmd --get-active-zones` lists `ens1f1 wg0 wg-fibre wg-lan` in `apiary-swarm`. udev names precision's NetXen card by slot (`ens1f0` LAN, `ens1f1` fibre); if a hardware change renames it, fix `hosts/precision.nm` and `../firewall/hosts/precision.env` before applying either.
3. Docker: `docker info` (swarm `active`, NodeAddr `10.8.0.3`, manager), and `docker node ls` from every manager.
4. Arcane: `systemctl --user is-active arcane-fibre-tunnel`, `curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:13552/api/health` → 200, and environment `precision` `online` in the manager.
5. Runners: every unit in `hosts/precision-runners.txt` active and online in GitHub. `precision-swarm-host-guard.service` and `ci-mirror-watch.timer` active, `ci-mirror-precision_mirror` 1/1, and `curl http://172.16.0.1:15555/v2/` on precision → 200 (that address is the `ci-mirror0` dummy interface from `hosts/precision.nm`, #3664).
6. Run a GitOps sync, and confirm homeserver ingest is still rising with public `source.ip`.

## Sensor and edge stacks: what replaces per-service hardening (#3593, #3595)

Two things a Compose file sets per service cannot be expressed in a swarm stack:

- **`security_opt: no-new-privileges`.** `docker service create` has no such option and `docker stack deploy` drops it (checked on Docker 29.9.2, API 1.56). Arcane's stack deploy, which every stack here goes through, does carry it: the service spec gets `Privileges.NoNewPrivileges: true` and the task runs with `NoNewPrivs: 1` (live on `dashboard-sessions` on precision, whose daemon has no daemon-wide flag, and on the #3593 setuid sensors, 2026-11-08). So a stack that needs the flag before the daemon change sets it per service; the setuid-bearing sensors (cowrie, mailoney, elasticpot, galah, dionaea, snare) do. Decision (Xore, 2026-10-31, option A on #3587): `"no-new-privileges": true` daemon-wide in `/etc/docker/daemon.json`. The **VPS** has had it since its installer was written (`docker info` lists `name=no-new-privileges`; all 50 containers run with `NoNewPrivs: 1`). The **homeserver** gets it in the post-benchmark dockerd restart window (`scripts/install-homeserver.sh` `step_docker_daemon_config`, or the same key added surgically to the live file). Exemption: `hp-tanner-docker` sets `no-new-privileges:false` (privileged nested daemon).
- **Binding a published port to one address.** A `mode: host` port binds every address of the node. On the homeserver, `home-swarm-host-guard.sh` drops NEW flows to every listed sensor port unless they come from the VPS on `wg0` to `10.8.0.2` (then `home-wg-forward` applies its own list). Since #3769 it drops only flows Docker's publish DNAT rewrote (`--ctstate DNAT`), i.e. flows whose original destination was a homeserver address: the only DNAT entry point on the homeserver is nat `PREROUTING -m addrtype --dst-type LOCAL -j DOCKER`. Container-to-container traffic, container egress and routed VM traffic (e.g. RDP to the libvirt guests) keep their destination and pass, so a guarded port may be one other workloads use internally (8080, 8090, 3389). Local containers (`LOCAL_IFS`, default `docker0 docker_gwbridge br-+`) may still reach `10.8.0.2`, as they could while the sensors were Compose services published there (e.g. the sonicwall-sma decoy's AMC relay to `10.8.0.2:18083`); the LAN interfaces get no such exemption. `scripts/check-swarm-stacks.py` fails a sensor stack whose host-mode port is not in `homeserver-swarm-host-ports.txt`, and fails any sensor port not in `mode: host`. Ports that Compose bound to `127.0.0.1` only (the `ghidra` stack: 9090, 9091, 11434, 19500) go in the second list, `homeserver-swarm-loopback-ports.txt` (#3587): for those the guard drops every DNATed flow before the hub and local-bridge exemptions, so only host processes reach them, on `127.0.0.1` through `docker-proxy` (host-local, never in FORWARD). The lint accepts a port from either list and refuses a port in both. **IPv6 (#4977):** `docker-proxy` also listens on `[::]` for every published port, and IPv6 is never DNATed here, so an IPv6 client (a LAN host on the uplink's link-local address) reaches the proxy as host `INPUT` and never meets the IPv4 `DOCKER-USER` rules. With a loopback list the guard also builds the ip6tables chain `APIARY-SWARM-HOST6`, hooked from `INPUT` and (for DNATed flows) the IPv6 `DOCKER-USER`: every NEW flow to a loopback-only port that does not arrive on `lo` is logged (`apiary-swarm-loopback6: `) and dropped, whatever the firewalld zones allow. The hub-reachable sensor list stays IPv4-only (the hub path is IPv4; firewalld `public` rejects those ports on IPv6). `install-homeserver.sh` also removes the `cockpit` service (9090/tcp) from firewalld `public`, runtime and permanent, no reload, and `check-swarm-stacks.py` fails if the guard loses its IPv6 chain or the installer keeps or adds cockpit or opens a loopback-list port in firewalld.
  **Swarm tasks (#4990):** Docker's publish DNAT skips flows that arrive on `docker_gwbridge`, the bridge every task leaves through, so a task that dials one of the host's own addresses reaches `docker-proxy` as host `INPUT`, not through `DOCKER-USER`. The guard's chain `APIARY-SWARM-INPUT` drops NEW flows to loopback-only and builder-only ports on every interface but `lo` (`apiary-swarm-input: `). The hub-reachable ports are not in it: local containers may use those.
  **Builder-only ports (#3587):** the third list, `<host>-swarm-builder-ports.txt`, is for the CI registry mirror (15555). A container on `docker0` may open it at `172.16.0.1`, and so may host processes; everything else is dropped. precision runs the same guard script with only this list.

  **What a task may open on the homeserver (#3587):** the fourth list, `homeserver-swarm-task-hosts.txt`, holds `proto address port` rows. A task leaves through `docker_gwbridge`, and every NEW flow from there to a host address or into a Compose bridge that is not on the list is logged (`apiary-swarm-task: `) and dropped, on IPv4 and IPv6. Task addresses change with every restart, so a row counts for all tasks. That is why a service that needs another stack joins one of its overlays instead of using a port on the host; a row is the exception. A new dependency on a host port shows up as a timeout in the service and as a line in `journalctl -k`.

**Audit before the homeserver change (2026-10-31, live, every running container):** 67 of about 80 homeserver containers already run with `no-new-privileges` per service. Among the others (13 to 15, depending on short-lived containers), no process had gained privilege by setuid, setgid or file capabilities (per-process real/effective IDs and `CapEff` from `/proc`), and no repository Dockerfile `RUN` uses a setuid tool. Suricata on the VPS drops to its own user with retained capabilities (libcap-ng), which works under the flag: it already runs that way there, and a test container with the flag reached `Engine started`. Watch after the restart: `hp-tanner-docker` (exempted), the privileged `buildx_buildkit_*` builders (their `RUN` steps inherit the flag; run one CI image build), and `technitium-dns` and the Arkime containers (root, no gain seen).

**Install or update the guards.** One script for a first install, a changed port list and a new version:

```bash
sudo ops/firewall/install-host-guards.sh homeserver   # home-wg-forward and home-swarm-host-guard
sudo ops/firewall/install-host-guards.sh precision    # precision-swarm-host-guard
sudo /usr/local/libexec/apiary-home-swarm-host-guard status
```

- It backs up every file it changes, puts the script, lists and units in place, and only then reloads the units. Keep that order when you do it by hand: never `systemctl stop` first and install after it, because the old script's rollback does not know the chains of a newer version. The reload hooks the new rules in before it takes the old ones out, so the ports are never unguarded; a `systemctl restart` stops the unit first and leaves them open for about a second. Neither host needs a firewalld reload.
- On a host without a guard, arm the timed rollback from the script's header first.
- `apply` does nothing when the state is complete. Anything else (a half-built chain, a lost hook, an older list) it builds again, so `systemctl reload` always repairs. The units retry a failed apply five times, then fail and raise the unit alarm.
- `scripts/install-homeserver.sh` runs it (step `host-guards`) before the first stack starts.

After a list change, prove each port from the LAN (`nmap` against the LAN address: `filtered`, an `apiary-swarm-host:` kernel log line) and through the VPS (a real request indexed with its public `source.ip`).

## Runbook: lost quorum

Two of three managers gone (or the old two-manager case, #3708): any surviving manager reports `The swarm does not have a leader`; nothing can be listed, scheduled or changed, and running tasks keep running. The full procedure, with the checks and the reasons behind each step, is [docs/HOMESERVER-VAR-RECOVERY.md part 12](../../docs/HOMESERVER-VAR-RECOVERY.md#12-swarm-quorum-recovery). `swarm-membership.sh` scripts the swarm half, from the admin workstation:

```bash
ops/swarm/swarm-membership.sh status                         # confirm no manager answers
ops/swarm/swarm-membership.sh restore-quorum precision --yes # backup to /root on the survivor, then --force-new-cluster on 10.8.0.3
ops/swarm/swarm-membership.sh forget homeserver --yes        # remove each dead node entry
# rebuild the dead host, then on it: swarm-plane.sh backup/arm/apply (2377 from its peers), and
ops/swarm/swarm-membership.sh join homeserver                # manager via a live manager; paused while it is rebuilt
ops/swarm/swarm-membership.sh labels
ops/swarm/swarm-membership.sh status
```

Set the homeserver `active` again before starting Ollama or Galah (#3722). `restore-quorum` refuses while any manager still answers with quorum, and refuses a survivor without raft WAL. It keeps services, configs, secrets and the survivors' labels; expect the new leader to replace stale tasks (`Failed "No such container"`). `join` runs `container-dns.sh rejoin` on the joined host (#3621). After the rebuild, re-run `swarm-plane.sh apply` on **every** host and read the semantic diff: a lost `/var` also loses `/var/lib/apiary-firewall` and can leave old LAN accepts behind.

The 2026-10-19 recovery used exactly this sequence by hand, from precision, and the VPS reconnected on its own (records on [#3587](https://github.com/Xore-Inc/APIARY/issues/3587)).

## Runbook: key rotation

Run on suspected compromise or yearly, one tunnel at a time, inside the dead-man of the host whose key changes (procedure and rationale: [docs/SWARM-NETWORK.md](../../docs/SWARM-NETWORK.md#key-handling-and-rotation)).
- **`wg-fibre` / `wg-lan`** (homeserver↔precision): rotate one side while the other tunnel carries the hub route. Example: rotating `wg-fibre`, first confirm the failover proof above works. Then generate the new key on the host, pipe the new public key into the peer's config, and `wg set` both ends; `peer-route` fails over and back on its own. Record the date on the issue.
- **Hub `wg0`, precision spoke:** generate a new precision `wg0.key` and a new PSK on the VPS (`wg genpsk`). On the VPS, `vps-hub-peer.sh arm OLD.pub`, then add the new peer with `vps-hub-peer.sh add` and remove the old one with `wg set wg0 peer OLD remove` (and its `wg0.conf` block). Re-render precision `wg0.conf`, then `systemctl restart wg-quick@wg0` on precision. Precision's hub path carries only VPS↔precision swarm traffic.
- **Hub `wg0`, homeserver spoke or VPS key:** this tunnel carries live sensor forwarding. Use `scripts/install-homeserver.sh`'s `step_wireguard_sync_vps_peer` path, inside a VPS dead-man, with ingest probes, at a quiet time. A VPS key change also needs re-rendering precision `wg0.conf`.
- **Arcane tunnel SSH key:** a new key pair in `/var/lib/github-runners/precision-services/arcane/ssh/` on precision, and a matching update of the restricted line from `hosts/homeserver-arcane-authorized_keys.fragment`.

## Known consequences

- The VPS dockerd now runs without `live-restore` (swarm requirement). A dockerd restart there restarts portbridge and the edge containers; restart policies bring them back.
- `scripts/install-vps.sh` renders a `[Peer]` for every spoke in `hosts/hub-peers.txt` (#3619). It takes the keys from that spoke's block in the current `wg0.conf`, or else from `/etc/wireguard/<name>.pub`/`.psk`. On a rebuild, restore `/etc/wireguard` from the backup (`vps/wireguard/`) first. A spoke with no keys is skipped with a warning, and the installer summary lists it. Re-add it with `vps-hub-peer.sh add`. The homeserver spoke is never skipped: without a key it gets a placeholder that `install-homeserver.sh` replaces.
- Dry-run the hub render on the VPS (read-only, prints no secrets): `sudo sh ops/swarm/vps-hub-peer.sh render ops/swarm/hosts/hub-peers.txt 10.8.0.2 | grep -v '^PresharedKey'`, then compare the `PublicKey`/`AllowedIPs` pairs with `sudo wg show wg0 allowed-ips`.
- The Arcane manager stays a Compose project; phase 3 (#3590) moves stacks under Arcane GitOps.
