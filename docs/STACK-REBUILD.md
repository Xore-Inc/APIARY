# Rebuilding the stack from scratch

[← back to README](../README.md)

A runbook for a **deliberate full reset**: every Arcane-managed stack (home) and the
plain-Compose VPS stack stopped, every honeypot-owned volume and log wiped,
everything brought back up cold. Different from
[`docs/analysis/RECOVERY.md`](analysis/RECOVERY.md), which restores a backup
archive onto a *replacement* host — this is for the *same* hosts, on purpose,
usually after a schema/volume-layout change or when historical data is no
longer worth keeping.

**If `/var` itself was lost** (the filesystem under `/var/dockge/stacks`,
Docker data and Arcane state is gone, not deliberately wiped), this is the
wrong page: start at
[`HOMESERVER-VAR-RECOVERY.md`](HOMESERVER-VAR-RECOVERY.md). It restores from
the essentials archive first and uses Arcane, not the `docker compose` loops
below. The traps below still apply to it.

[`../factory-reset.sh`](../factory-reset.sh) (see [`RECOVERY.md`](RECOVERY.md))
automates the homeserver-side steps below (stop, back up via
`scripts/backup-honeypot.sh`, optionally wipe, restart) as one command. This
doc remains the source of truth for *why* each step exists and the ordering
traps hit on the first live run — read it before trusting the script blind,
and definitely before doing any of this by hand on the VPS side, which the
script doesn't touch.

> **Do not mistake the decoy for the data cluster (#4012).** A service on port 9200 that
> answers as Elasticsearch 7.17.9, cluster `nexusai-logging-prod`, is the multipot decoy
> (homeserver `10.8.0.2:19200`, public 9200 on the VPS). The real cluster is the Swarm
> service `elasticsearch_es`, reached only as `https://elasticsearch:9200` on the `apiary-es` overlay with
> credentials. See [`elasticsearch-security.md`](elasticsearch-security.md).

Since #258 split the stack into independent Arcane-managed projects
(`honeypot-init`, `honeypot-conpot`, `honeypot-cowrie`, `honeypot-multipot`,
`honeypot-http`, `honeypot-dnp3`, `honeypot-dionaea`, `honeypot-dicompot`,
`honeypot-dns-honeypot`, `honeypot-citrix-honeypot`, `honeypot-cisco-asa-honeypot`,
`honeypot-rdp-honeypot`, `honeypot-endlessh`,
`honeypot-payload-analysis`, `honeypot-tanner`, `honeypot-elk`,
`honeypot-dashboard`, `honeypot-utilities`, plus the then-empty
`APIARY`), a full reset is no longer "stop the stack, `docker compose
down -v`, start it again" — it's an ordered sequence across projects with a
couple of real circular-dependency traps. That 19-project list was
accurate for the day; the fleet is now **33 manifest entries under
`arcane/home/`**, and the two loops below are written against the full
current set rather than that original nineteen. This doc exists because
the first live run of this sequence (2026-08-02) hit three of them.

`honeypot-keycloak` (the identity stack, `docs/KEYCLOAK-OPERATIONS.md`)
is intentionally handled separately below rather than folded into the
`honeypot-*` list above: it deploys to `/var/dockge/stacks/honeypot-keycloak`,
not `/opt/stacks/$s` like every other split stack, and its Postgres volume
holds identity data (accounts, sessions) that a routine full reset should
not touch by default.

## What survives, what doesn't

**Preserved, never touched:**
- Every stack's `.env` file
- VPS `traefik/certs/` and `traefik/dynamic.yml` (never blind-overwrite these —
  see the standing rule; certs can't be trivially reissued, `dynamic.yml`
  carries the real domain)
- `suricata-rules` (VPS) and `portbridge-blackhole` (VPS) — rule/blocklist
  state, not event data
- `state/personas/applied.json` — persona-apply is idempotent and re-verifies
  it, not something a reset needs to force
- `honeypot-keycloak`'s Postgres volume (identity data: accounts, sessions,
  realm state) — a routine full reset of the honeypot/sensor stack has no
  reason to also destroy every operator's account and force re-bootstrapping
  Keycloak from scratch. If identity data genuinely needs wiping too, that's
  a separate, deliberate decision -- follow
  `docs/KEYCLOAK-OPERATIONS.md`'s own "Upgrade and rebuild procedure" (§7)
  clean-rebuild steps instead of folding it into this reset.
- Unrelated services sharing the same hosts (other tenants' `socat-*`
  forwarders, other Compose projects entirely — a full-reset instruction
  scopes to APIARY, never to everything running on the box)

**Wiped:** every honeypot-owned Docker volume (`es-data`, `dionaea-lib`,
`dashboard-state`, `yara-results`, `evebox-config`, `arkime-pcap`,
`snare-pages`, `reporter-data`, and any orphaned pre-split leftovers still
named `APIARY_*`), every log directory under
`logs/`, `state/filebeat` (Filebeat's read-offset registry),
`state/dedupe` (payload-dedupe's hash cache), `state/init-markers` (forces
every one-shot bootstrap job in `honeypot-init` to rerun), and on the VPS,
`logs/suricata/*` and `logs/portbridge/*`.

## Order of operations

### 1. Stop the VPS side first

Do this **before** touching the homeserver's Arkime pipeline. Arkime consumes
PCAP files that arrive over an sshfs mount from the VPS's Suricata; if you
reset the VPS *after* Arkime is already back up and ingesting, it ends up
mixing pre-reset and post-reset capture files into the same session data —
confusing at best.

Suricata and portbridge run as the swarm stacks `vps-suricata` and
`vps-portbridge` (#3595).

```bash
# from the workstation (scales the stacks to 0 through Arcane, #3135)
ops/swarm/stackctl.py pause vps-suricata vps-portbridge
ssh vps
sudo find /opt/stacks/apiary/logs/suricata -mindepth 1 -delete
sudo find /opt/stacks/apiary/logs/portbridge -mindepth 1 -delete
```

### 2. Stop and wipe the homeserver

```bash
ssh homeserver
# Every stack except the identity tier. It holds identity data a routine reset
# should preserve (see "What survives" above) and nothing here needs it stopped.
for stack in $(docker stack ls --format '{{.Name}}' | grep -vx keycloak); do
  case "$stack" in vps-*|edge-*) continue ;; esac   # the VPS: step 1
  docker stack services "$stack" --format '{{.Name}}=0'
done | xargs docker service scale
# The VM of tanner's emulators
systemctl stop apiary-emulator-check.timer apiary-emulator-vm
```

A sync that runs meanwhile starts its stack again, so don't merge anything to `main`
until the reset is through.

Then remove every honeypot-owned volume (list above), and wipe every log
directory under `/opt/stacks/apiary/logs/` **except** `suricata/` and
`portbridge/` (those are sshfs mounts from the VPS, already handled in step 1
and read-only from this side). Don't forget `logs/arkime-raw/` — it's the
local copy `pcap-sync` makes of the VPS's PCAP files, easy to miss since it's
not named after a sensor, and it will silently retain stale files if you wipe
everything else but leave `pcap-sync`/`arkime-capture` running during the
sweep. Stop them first if they're still up.

Recreate each sensor's log directory with the ownership `mkown` in
[`scripts/reset-logs.sh`](../scripts/reset-logs.sh) uses (2000 for
cowrie/conpot, 1000 for dionaea, 65534 for everything else) — **except
`logs/snare`, which needs `root:root`, not 65534:65534. See the pitfall below.**

Also `sudo mkdir -p logs/suricata/pcap` on the **VPS** side (not the
homeserver) before Suricata starts back up there — its own `suricata.yaml`
documents that it will not create this subdirectory itself.

### 3. Start Elasticsearch before honeypot-init

This is the real trap. `honeypot-init`'s `elasticsearch-setup` and `arkime-init`
jobs need a running, healthy Elasticsearch to create the index templates and the
Arkime admin user. After a full stop nothing is running, so with `honeypot-init`
first they wait forever for a service that doesn't exist yet.

`honeypot-init` also expects `dionaea-lib`, `yara-results`, and `honeynet` to
already exist (`external: true` in `arcane/home/honeypot-init/compose.yml`) — if you wiped
those volumes in step 2, create empty placeholders first:

```bash
docker volume create dionaea-lib
docker volume create yara-results
# honeynet is a network, not a volume -- confirm it survived:
docker network ls | grep honeynet   # recreate with `docker network create honeynet` if not
```

On a cold host `state/init-markers` must also be mode 0777 before
honeypot-init runs (`install -d -m 777 state/init-markers`), and
`state/honeyfs/cowrie` and `state/honeyfs/cowrie-share` must exist owned by
2000:2000. Without the first, every one-shot does its work and then exits 1
on `touch /markers/<job>.done: Permission denied`.

Then:

```bash
# from the workstation
ops/swarm/stackctl.py deploy elasticsearch
# once it is healthy:
ops/swarm/stackctl.py deploy kibana
# then on the homeserver:
cd /var/dockge/stacks/honeypot-init && docker compose up -d
# elasticsearch-setup / arkime-init / honeypot-kibana-setup / log-init /
# persona-apply / snare-clone should all Exit(0)
```

`honeypot-kibana-setup` waits 5 minutes for Kibana and then ends with
`FAILED at wait for Kibana`. Once Kibana is up, run `docker compose up -d`
again.

A clean run ends with the sentinel `init-complete` (#4072), and a failing job
fails the deploy. Judge by `docker ps -a` and the markers.

### 3b. The model server before Galah

`galah-broker` joins the overlay of the `llm` stack, and `sensor-galah` joins the
broker's, so deploy `llm`, `galah-broker` and `sensor-galah` in this order. A
full reset does not leave the Swarm: `docker swarm leave` is never part of this
runbook.

### 4. Bring up everything else

This section is for a deliberate reset, where the host's `/var`,
permissions and installer-provisioned state are intact. On a **fresh
`/var`** more than ordering matters: the installer steps listed in
[`HOMESERVER-VAR-RECOVERY.md`](HOMESERVER-VAR-RECOVERY.md) part 8 are needed
(enrichment output directories, GeoIP and threat-intel profiles, backend
ACLs, `/var/image-sbom`).

On a healthy host the order doesn't matter from here: a stack that starts before
what it reads from retries until it is there.

```bash
# from the workstation; `deploy` restores the replica counts of the stack file
for stack in $(ls swarm/stacks); do
  case "$stack" in vps-*|edge-*|keycloak|elasticsearch|*.json) continue ;; esac
  ops/swarm/stackctl.py deploy "$stack"
done
# on the homeserver
systemctl start apiary-emulator-vm apiary-emulator-check.timer
```

### 5. Bring the VPS back up

```bash
# from the workstation: scales vps-suricata and vps-portbridge back up
ops/swarm/stackctl.py resume
```

The mass-scanner blackhole is on (Xore 2026-12-21, #4929). `blackhole-refresh`
in `vps-portbridge` runs 1 replica and refreshes maltrail's list daily.
portbridge drops connections from listed scanners, so those scanners never
reach a honeypot. Suricata and Zeek still see them.

There is no `portbridge-log-rotate` service to start or stop. It was removed
in #1779, and its only job — pruning the renamed `portbridge.json.*` files
once they age out — is what `portbridge-log-maintenance` does now, per that
script's own header. A stop or start naming it fails on a container that does
not exist, which in a reset runbook is a step that silently does nothing.

The manual blocklist is not a compose service any more (#4432): it is pulled
by the host timer `apiary-manual-blackhole-pull.timer`, signed with the VPS's
`vps-export` identity, and a reset leaves it alone. On a clean rebuild, issue
the identity (`issue-service-identity.sh vps-export`), add its line to the
dashboard's `export-identities`, `--activate` it, then run
`vps/install-manual-blackhole-pull.sh` ([BACKEND-TRUST-BOUNDARY.md](https://github.com/Xore-Inc/apiary-backend/blob/main/docs/BACKEND-TRUST-BOUNDARY.md), "The
VPS export pull's identity"). `suricata-update` is covered separately,
just below.

`suricata` depends on `suricata-update` (`condition: service_completed_successfully`)
— if `suricata-update`'s container is still sitting there `Exited(0)` from a
previous run, Compose treats the condition as already satisfied and won't
rerun it. That's fine for a routine reset (rules don't need re-pulling); force
a fresh pull first with `docker compose rm -f suricata-update` if you want one.

### 6. Verify

```bash
# On the homeserver:
docker ps --filter health=unhealthy --format '{{.Names}}'
docker ps -a --filter status=exited --format '{{.Names}}\t{{.Status}}'
curl -s -o /dev/null -w '%{http_code}\n' http://10.8.0.2:19092/healthz   # dashboard (apiary-dashboard)
docker run --rm --network honeynet curlimages/curl:latest -s \
  http://elasticsearch:9200/honeypot-v2-*/_count                  # events flowing
```

## Pitfalls hit on the first live run

**`snare` crash-loops with `Failed to access path: /opt/snare`.**
`mushorg/snare`'s own `check_privileges()` calls `os.access(path, os.W_OK)`
*before* the process drops privileges (`drop_privileges()` runs much later,
after the HTTP server has already started) — so at that check, the process is
still uid 0. The compose file gives it `cap_drop: [ALL]` with only
`SETUID`/`SETGID` added back, deliberately withholding `DAC_OVERRIDE` — so uid
0 here is *not* exempt from ordinary permission checks the way root normally
is. It needs to actually **own** `/opt/snare` to pass. `chown 65534:65534`
(the UID every other sensor in the Tanner group uses) breaks it; use
`root:root`. `scripts/reset-logs.sh`'s `mkown` call for `logs/snare` already
reflects this fix.

**Arkime says "This is a fresh Arkime install... must do init" in a
restart loop.** Expected the moment `es-data` is wiped — `arkime-init`
(honeypot-init) creates Arkime's Elasticsearch indices and admin user, and a
fresh `es-data` volume has neither. Not a bug, just confirms step 3's ordering
matters: if you see this, `honeypot-init`'s `arkime-init`/`elasticsearch-setup`
either haven't run yet or ran before Elasticsearch existed. Fix: clear their
markers and force them to rerun —

```bash
sudo rm -f state/init-markers/elasticsearch-setup.done state/init-markers/arkime-init.done
cd /opt/stacks/honeypot-init
docker compose -f compose.yml rm -f elasticsearch-setup arkime-init honeypot-kibana-setup
docker compose -f compose.yml up -d
```

**Docker's default address pools exhaust with this many stacks.** Each
split project gets at least one bridge network (its own private one, or the
implicit per-project default). On a host already running ~30 unrelated
Compose projects, `docker network create` can start failing with `all
predefined address pools have been fully subnetted`. Not something a reset
causes by itself, but a reset is exactly when you're recreating every
network at once and most likely to hit it. Fixed permanently (not per-reset)
by widening `default-address-pools` in `/etc/docker/daemon.json` and
restarting the Docker daemon — see `docs/CI-CD.md`'s `honeypot-utilities`
section for the exact config used here. A daemon restart kills any container
on the host with no `restart:` policy of its own, honeypot or not — check for
casualties afterward (`docker ps -a --filter status=exited`).

**Elasticsearch has no host-published port.** `curl http://localhost:9200`
from either host never reaches it — reach it via a throwaway container on
`honeynet` instead: `docker run --rm --network honeynet curlimages/curl:latest
curl ...`. `scripts/reset-logs.sh` does this internally now; worth remembering
for ad hoc debugging too.
