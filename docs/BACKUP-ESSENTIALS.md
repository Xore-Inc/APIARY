# Essentials backup and restore

[← back to README](../README.md)

The backup that exists so the stack can be rebuilt. It captures what cannot be
recreated from this repository — secrets, keys, certificates, the Keycloak
identity database, operator-edited config, and the operator-authored
Elasticsearch documents the dashboard keeps — and deliberately nothing else.

For a *deliberate* reset of a working host see [`RECOVERY.md`](RECOVERY.md);
for restoring onto a replacement host see
[`analysis/RECOVERY.md`](analysis/RECOVERY.md); for the homeserver whose
`/var` was lost, with this restore as one stage of a longer procedure, see
[`HOMESERVER-VAR-RECOVERY.md`](HOMESERVER-VAR-RECOVERY.md) (the worked
example is #3708).

## What is and isn't in it

**In**, roughly 23 MB uncompressed as of 2026-08-23. By 2026-12-11 the archive was about 153 MB; see [Archive size](#archive-size):

| | |
|---|---|
| `homeserver/env/*.env` | one file per Arcane/Dockge stack (40 under `/var/dockge/stacks/` as of 2026-09-27) |
| `homeserver/secrets/` | secret files kept beside a stack rather than in its `.env` |
| `homeserver/wireguard/` | `wg0.conf` including the private key |
| `homeserver/etc-apiary/` | everything in `/etc/apiary` except old `.bak` copies: service identities, Elasticsearch users and CA, feed keys, sandbox keys, firewall lists (since 2026-12-22, #5105). To put it back, set the owners from `owners.txt` first (next row), then `tar -C homeserver/etc-apiary -cf - . \| tar -C /etc/apiary -xpf -`, as root |
| `homeserver/owners.txt`, `vps/owners.txt` | mode, owner and path of every file, because the archive itself doesn't keep owners. As root: `. repo/scripts/lib/backup-collect.sh; restore_owners homeserver`. It fails when an entry is missing or can't be set |
| `homeserver/sensor-settings/` | private settings of the sensors: the folders below `/opt/stacks/apiary/state` that a service of a `sensor-*` stack mounts read-only, also one at 0 replicas (#5355). `sensor-settings.names` is the list of them |
| `homeserver/etc-apiary-rules-publish/` | `/etc/apiary-rules-publish` without its token: the rules publisher's catalogue and deny list, which exist only there (#5329) |
| `homeserver/backend-tls/` | the backend's certificate authority and certificates, for `/etc/apiary/backend-tls` and `backend-tls-ca` |
| `homeserver/swarm-secrets/`, `vps/swarm-secrets/` | the values of the Swarm secrets, one file each, named like the secret. `MANIFEST.txt` lists those no running service used, which aren't in it |
| `homeserver/installer/` | the installer's answers file(s), which exist only on the root filesystem a reinstall wipes. Collected from every place it lives (`/etc/apiary/install-home.conf`, `/root/apiary-install/`, `/home/*/install/`, and the older `/root/`, `/home/*/`), named after the full source path with `_` for `/`, mtimes kept — restore the newest |
| `homeserver/technitium/` | hand-maintained Technitium DNS config (not the `blocklists/` download cache or `cache.bin`, which Technitium rebuilds) |
| `homeserver/technitium-stack/` | the DNS server's `compose.yml` and `image/Dockerfile`, which aren't in this repository. The installer reads the folder as `TECHNITIUM_STACK_DIR` |
| `homeserver/keycloak/keycloak.sql.gz` | `pg_dump` of the identity DB — realm, clients, client secrets, users |
| `homeserver/es-operator-state/` | the dashboard's operator-authored Elasticsearch documents, as mapping + compressed NDJSON — see [Operator state](#operator-state) |
| `homeserver/volumes/` | `dashboard-state`, `honeypot-arcane_arcane-data`, `honeypot-elk_evebox-config`, `honeypot-canarytokens_canarytokens-redis-data`, `honeypot-dashboard_es-importer-state` — the Arcane-prefixed names are the real volume names |
| `vps/env/vps.env`, `vps/secrets/`, `vps/traefik/`, `vps/wireguard/` | the VPS's entire config surface, including the Traefik origin certificates |
| `*/manifest/` | host reference notes — disks, volumes, containers, WireGuard, nftables |
| `repo/docs/`, `repo/scripts/`, `repo/analysis/` | this repository's runbooks and operational scripts |
| `repo/modules/apiary-analysis/` | the analysis part (Ghidra, models, rule feeds, GitHub publisher): runbooks, installers and stacks, from [apiary-analysis](https://github.com/Xore-Inc/apiary-analysis) |
| `repo/modules/apiary-sandbox/` | the sandbox runbooks, from [apiary-sandbox](https://github.com/Xore-Inc/apiary-sandbox) |

**Out**, on purpose. These are bulk capture data, and a rebuilt stack does not
need any of them to come back up (sizes measured live 2026-08-23):

| | | |
|---|---|---|
| `es-data` | 30 GB | the Elasticsearch store — events, alerts, and every *derived* `dashboard-*` index. The exception, the operator-authored indices, is exported separately: see [Operator state](#operator-state) |
| `state/elasticsearch-snapshots` | 14 GB | the ES snapshot repository |
| `dionaea-lib` | 90 GB | captured malware samples |
| `/var/dockge/sandbox` | 105 GB | Windows sandbox golden images and ISOs |
| `ghidra_ollama_models` | 18 GB | re-pullable model weights |
| `arcane-trivy-cache` | 5.6 GB | rebuildable scanner cache |
| `reporter-data` | 2.8 GB | generated reports |
| `ghidra_ghidra_projects` | 158 MB | analysis output derived from payloads |
| Technitium query logs, stats DBs, `blocklists/`, `cache.bin` | ~115 MB | DNS query log, downloaded blocklist copies and the DNS answer cache, all re-created by Technitium |
| sensor logs, PCAP, Filebeat registries | | |

The runbooks ride along on purpose. Without them a rebuild that starts from one
of these sticks has every secret in the fleet and no instructions — the restore
procedure, the stack start order, the disk layout and the Keycloak runbook
would all live only in git, on a host you are trying to reach from a machine
you have not rebuilt yet. It costs 3 MB.

Each destination also gets a plaintext `RESTORE-README.txt` beside the
archives. The runbooks are *inside* the archive, which is the wrong side of the
encryption if what you have forgotten is how to open it; that one file is
unencrypted, holds no secret, and carries the `gpg -d` command and the reading
order.

**A stack restored from this comes back with its own identity, its
configuration and its dashboard settings intact, and with an empty event
history.** That is the trade. If captured data ever needs preserving, give it
its own job with its own retention — do not couple it to this one. Coupling is
precisely what broke the previous arrangement (see *History* below).

## Operator state

`es-data` is out of scope here, and that is correct for the bulk of it: it is
tens of gigabytes of captured telemetry. It is *not* correct for the fourteen small
`dashboard-*-v1` indices an operator types into rather than captures. An admin
config change, a user's saved preferences, an alert somebody acknowledged, a
canarytoken somebody deployed, a manual IP block, a workbench recipe — none of
those exist anywhere but Elasticsearch, and nothing in the pipeline can
regenerate any of them.

They are exported as mapping + compressed NDJSON by
[`scripts/es-operator-state-backup.py`](../scripts/es-operator-state-backup.py)
into `homeserver/es-operator-state/` (and, from the on-host copy,
`es-operator-state/` at the top of that backup directory). That script's
`--list` prints the whole split from the same ledger it walks:

| Exported | Written by | Why it is here |
|---|---|---|
| `dashboard-config-v1` | an admin save | the configuration singleton |
| `dashboard-users-v1` | a user | user projections + per-user preferences |
| `dashboard-alert-state-v1` | an operator's ack or review | only the acknowledged or reviewed alerts; the pipeline writes the others (#5105) |
| `dashboard-canarytokens-v1` | the canarytokens page | deployed decoy token definitions |
| `dashboard-credentials-v1` | the credentials page | bait credentials provisioned into honeypot filesystems, with the ids needed to manage them |
| `dashboard-ip-block-v1` | the manual block list | the list the VPS firewall puller consumes every 5 minutes |
| `dashboard-reports-definitions-v1` | the reports page | the report-definitions singleton |
| `dashboard-workbench-recipes-v1` | the workbench | one immutable document per `id:revision` |
| `dashboard-run-subscriptions-v1` | the workbench | the filters accounts follow finished runs with |
| `dashboard-workbench-run-notes-v1` | the workbench | notes people wrote on a run; a run can be repeated, its notes cannot |
| `dashboard-ml-anomaly-ack-v1` | an operator's ack on an anomaly | acks and notes |
| `dashboard-problem-reports-v1` | the "report a problem" button | operator-submitted, append-only, no ILM |
| `dashboard-alert-windows-v1` | an admin scheduling a window | when alert sending was held, for what, why and by whom |
| `dashboard-sensor-catalog-v1` | `scripts/additional_addons.py on` | the descriptions of add-ons from an additional source |

| Not exported | Regenerated by |
|---|---|
| `dashboard-payload-inventory-v1` | payload-inventory-worker, rescanning the payload stores |
| `dashboard-payload-bytes-v1` | the same scan |
| `dashboard-sources-v1` | the events of the last ten days, by the dashboard-rollups loop |
| `dashboard-static-analysis-v1` | a pure function of a payload's bytes, content-hash keyed |
| `dashboard-port-demand-v1` | a daily count over the captured connections |
| `dashboard-generated-reports-v1` | the reporter, from a report definition |
| `dashboard-workbench-runs-v1` | re-running a recipe, which is itself backed up |
| `dashboard-workbench-comparisons-v1` | submitting the comparison again |
| `dashboard-run-updates-v1` | runs that finish; it only names runs, which are not exported either |
| `dashboard-bff-v1-*` | per-request auth/session telemetry |
| `dashboard-intelligence-archive-v1` | the upstream intel feeds |

Each export writes its own `MANIFEST.txt` beside the documents, one row per
ledger index with the document count and size, and `absent`/`failed` for
anything it did not capture — so a truncated or unreachable cluster is visible
in the archive rather than looking like a clean run. Every page has to be a
complete answer (no timeout, every shard, the exact number of documents);
otherwise that index is `failed`, leaves no documents file, and the others go
on (#5624). Sizes are kilobytes per
index, except the acknowledged alerts (56 MiB, 7 MB compressed, on 25 December);
`ES_MAX_INDEX_BYTES` (170 MiB of uncompressed documents by default) caps any single index, and an
index that hits the cap is truncated *between documents* and flagged
`truncated` in the manifest. A cut-off or failed index makes the
run exit 1 (#5105).

**An SLM policy into `honeypot-fs` would not have been a backup.** That
repository is `state/elasticsearch-snapshots` on the same host as `es-data`,
and this script's on-host sibling excludes that path from its own archive — a
snapshot there dies with the disk. It would also have re-created the coupling
*History* below describes, where a broken snapshot took the config backup
down with it.

**How it reaches Elasticsearch (#4212).** The essentials run ships the
exporter to the homeserver with its remote script (the installer puts it
beside the libexec copy as `apiary-es-operator-state-backup.py`); it does not
use the homeserver's `/opt/stacks/apiary` checkout, which nothing updates. On
the homeserver it runs as root and talks to ES through a throwaway pinned
`curlimages/curl` container on the elasticsearch stack's internal overlay (`ES_NETWORK`,
default `apiary-es`) against `https://elasticsearch:9200`, reading the
response from the container's stdout. Its own
credential, user `apiary-operator-backup` (read + view_index_metadata on the
ledger indices, cluster `monitor`), is the curl config file
`/etc/apiary/es-clients/apiary-operator-backup.curlrc` (root, 0600, a single
`user = "apiary-operator-backup:<password>"` line). It is bind-mounted into the
container and read by curl (`-K`), so the password never appears in a command
line; for an `https` `ES_URL` the CA `/etc/apiary/es-ca.crt` is mounted too
(#3981).

**Staleness.** The run compares the installed copy's stamp with
`scripts/backup-essentials.sh` on `origin/main` of `REPO_DIR` (fetched best
effort), not with that checkout's working tree: the backup host's checkout is
`~/Github/APIARY-grit`, which sits on `grit-base` behind main. Re-run
`sudo scripts/install-backup-essentials.sh` from an up-to-date checkout after
a change lands.

Run the export by hand, or rehearse a restore, on the homeserver with a copy
of the script from main:

```bash
sudo python3 -I es-operator-state-backup.py --list
sudo python3 -I es-operator-state-backup.py --dest /tmp/es-state
sudo python3 -I es-operator-state-backup.py --verify /tmp/es-state   # whole? needs no cluster
```

## Where it goes

One location, written by the backup host (`hermes`): the homeserver's USB
disk. Xore decided on 2026-12-07 (#4456) that this is the only target; the old
workstation USB (`/run/media/xore/<uuid>/apiary-backups`, from the retired
`xps13`) and the backup host's own `~/apiary-backups` copy are gone from the
script, the installer and these docs.

| Location | Filesystem | Notes |
|---|---|---|
| `homeserver:/mnt/usb-recovery/apiary-backups` | ext4 (Samsung PSSD T7, label `APIARY-BACKUP`) | mounted from fstab by UUID with `nofail` |

The disk was a Ventoy stick formatted exfat until 2026-08-23, mounted
read-only and absent from `/etc/fstab` — so every write to it failed and it
would not have survived a reboot. It is now a single ext4 partition with a
proper `nofail` fstab entry, which also means it preserves ownership and the
archive's `0600`; exfat could express neither.

With a single destination there is no other copy to fall back on, so a disk
that is unmounted, unwritable or unreachable fails the run (exit 1). The
`mountpoint -q` check on the homeserver stays: with `nofail` a missing drive is
a missing mount, and without the check the archive would land on the
homeserver's root filesystem and look like success.

Retention (#4517) is the newest 30 archives **plus the first archive of each of
the last 12 calendar months** (`RETENTION`, `RETENTION_MONTHS`; about 150 MB
each). Pruning runs after each successful write and never touches a monthly
keeper: the rule is `scripts/lib/backup-retention.sh`
(`backup_retention_prune_list`, tested in
`tests/docs/test_4517_backup_retention.py`), installed beside the script by
`install-backup-essentials.sh`. See what a run would delete, without deleting:

```
scripts/backup-essentials.sh --prune-dry-run          # the real rule
RETENTION=5 scripts/backup-essentials.sh --prune-dry-run   # make the monthly keepers visible
```

The runbooks that ride in the archive (`repo/`) are taken from `origin/main` of
the checkout named by `REPO_DIR` (fetched at the start of the run), via
`git archive`, not from that checkout's working tree, whose HEAD may be a
detached agent base. Without a usable `origin/main` the working tree is the
fallback and the run logs a WARNING.

The analysis part and the sandbox runbooks come from apiary-analysis and
apiary-sandbox, at the commits `modules/lock.json` pins on `origin/main`. The
run keeps bare clones in `~/.cache/apiary/repos`, so it needs GitHub only when a
pin has moved. If it can't get them, or has no `origin/main`, the archive is
still written, but the run fails and names them.

## Encryption

Every archive is GPG symmetric AES256. It contains WireGuard private keys, TLS
private keys, OIDC client secrets and the full Keycloak user database, and the
only copy lives on a removable drive — plaintext there would mean
anyone who walks off with the disk owns the fleet.

Symmetric with a passphrase, not a keypair, so that recovery depends on one
string a human can keep in a password manager and nothing else. No key file
that itself needs backing up, no keyring, no dependency on this repo:

```bash
gpg -d apiary-essentials-<stamp>.tar.gz.gpg | tar xz
```

`scripts/install-backup-essentials.sh` generates the passphrase on first run,
stores it at `/etc/apiary-backup.pass` (0600, owned by the run user) and prints
it once. **Save it somewhere other than the machine being backed up** — a
passphrase that only exists on the dead host is not a passphrase.

Nothing unencrypted touches a disk (#5105). All three hosts collect in a folder in
memory that can't be swapped out, and the archive goes straight into `gpg`.

If the passphrase file is missing but archives from a previous passphrase
already exist on **the homeserver's USB disk**, the installer refuses to mint a new one — that would
leave those archives permanently unreadable. An unreachable homeserver counts
as "unknown, refuse" rather than "none found", since failing closed is the
point of the guard. Confirm the old passphrase is saved in the password
manager, then either write it back to `/etc/apiary-backup.pass` yourself or
re-run with `CONFIRM_NEW_PASSPHRASE=1` to accept minting a fresh one.

## Restore test

`apiary-backup-restore-test.timer` on the backup host runs
[`scripts/backup-restore-test.sh`](../scripts/backup-restore-test.sh) every
quarter; a failure opens an alarm. On the homeserver it decrypts the newest
archive into a private folder in memory, checks every part (checksum, required
folders, keys, certificates, volume archives, the sensors' settings, owners and
modes after setting them back), reads the operator documents the way a restore
does, and loads the identity database into a throwaway server without a network.
It removes both at the end, only what it made itself, and fails when one of them
stays or can't be checked.
Nothing leaves the server; the output is counts and names of checks. Run it by
hand after a change to the backup:

```bash
scripts/backup-restore-test.sh
```

## Running it

### Required items and exit status

A run exits **0 only if every required item was collected and the archive
reached the homeserver USB disk** (#3709). Otherwise it exits 1 and prints an
`ERROR:` line for each problem, so the systemd unit goes red and the journal
says why. The archive is still written to whatever is reachable — a partial
backup beats none — and `MANIFEST.txt` inside it records `status INCOMPLETE`
and what was missing.

| Required item | Looked for at | Why it cannot be skipped |
|---|---|---|
| installer answers file | `homeserver/installer/` | `install-homeserver.sh` will not run without it; not reconstructible from the repo |
| operator-state export | `homeserver/es-operator-state/MANIFEST.txt` | dashboard config, users, alert acks — in no other backup |
| Keycloak dump | `homeserver/keycloak/keycloak.sql.gz` | the realm, client secrets and users |
| stack `.env` files | `homeserver/env/*.env` (at least one) | the generated secrets that exist nowhere in git |
| WireGuard keys | `homeserver/wireguard/` | the homeserver's peer record on the VPS is valid only with this key |
| host keys and identities | `homeserver/etc-apiary/` | made on the host, exist nowhere else |
| Swarm secrets | `homeserver/swarm-secrets/` | Docker never gives a secret's value back |
| sensors' private settings | every folder in `homeserver/sensor-settings.names` | exist on that host only; without them a sensor keeps its ports closed |
| volumes | every archive in `homeserver/volumes.names`, whole | Arcane's definitions, canarytokens, dashboard state |
| owner lists | `homeserver/owners.txt`, `vps/owners.txt` | every collected file is on them, or a restore gets its owner wrong |

The operator-state export is read the way a restore reads it, not just looked
for. The two lists of names come from the host: an empty or missing one is a
failure too, never "nothing to do". Sensor settings that the last archive had
and no stack uses any more are a warning, because an add-on can be removed on
purpose; the backup host keeps that list in
`~/.local/state/apiary/sensor-settings.names`.

The checks run on the collected tree, not on the remote side's own messages, so
a collector that logs and carries on cannot produce a "successful" archive
without them. The Keycloak dump is taken from whichever Postgres runs: the
swarm task of `keycloak_postgres` (swarm phase 9, #3596) or the Compose
`hp-keycloak-postgres`, resolved by `scripts/lib/task-container.sh` (the
installer copies it to `/usr/local/libexec/apiary-task-container.sh`; the
collector prepends it to its homeserver script). Neither running, both
running, a failed `pg_dump` or a dump without its completion footer leaves no
`keycloak.sql.gz`. The on-host `scripts/backup-honeypot.sh` uses the same
helper and exits 1 in those cases, after writing the rest of its backup. A disk that is not mounted, not writable or
fails its checksum counts as a failed destination in the exit status; the
`mountpoint -q` guard stays, so an unattended run never writes into the
homeserver's root filesystem.

```bash
scripts/backup-essentials.sh              # collect and write to the homeserver USB
scripts/backup-essentials.sh --dry-run    # collect, print the tree and size, discard
scripts/backup-essentials.sh --list       # what the homeserver USB currently holds
scripts/backup-essentials.sh --check      # exit non-zero if the newest archive
                                           # on the USB is missing or stale (>48h,
                                           # override with MAX_AGE_HOURS), or the
                                           # installed copy is older than the checkout
```

Nothing runs `--check` on a schedule today; wire it into whatever host health
sweep exists, or a separate timer, if the timer silently disappearing (as it
did after the #1609 rebuild — see #3016) needs to be caught automatically.

Requirements on the backup host: SSH aliases `homeserver` and `vps` working
(see `~/.ssh/config`), passwordless `sudo` on the homeserver — the stack `.env`
files are root-owned and unreadable without it — and `gpg`.

The script only ever reads from the two servers.

### Automatic runs

```bash
sudo scripts/install-backup-essentials.sh
```

Installs `apiary-backup-essentials.timer` — daily, ±30 min jitter,
`Persistent=true` so a run missed while the backup host was powered off fires
at the next boot instead of being skipped.

The installer copies the script to `/usr/local/libexec/apiary-backup-essentials.sh`
and points the unit there, so **re-run the installer after every `git pull`**
that touches `scripts/backup-essentials.sh`; nothing else refreshes the copy
the timer runs. Forgetting did real damage once: the copy on the backup host
was six weeks old, predated the operator-state export, and every archive in
that time lacked the dashboard operator state (#3708/#3709).

The installer therefore also writes `/usr/local/libexec/apiary-backup-essentials.sh.src-sha256`,
the sha256 of the checkout script it copied. Every run, and `--check`, compares
that with `$REPO_DIR/scripts/backup-essentials.sh` and logs
`WARNING: installed copy ... is older than the checkout` (or `has no install
stamp`, for a copy installed before stamping existed) with the exact command to
run; `--check` exits non-zero on it. It is deliberately only a warning for the
scheduled run — a checkout sitting on a feature branch should not break the
backup — but it is repeated at the end of the run's output so it is the last
thing in the journal.

`scripts/install-backup-timer.sh` (the on-host copy) did the opposite until
#4250: it ran `backup-honeypot.sh` in place from `/opt/stacks/apiary`, on the
argument that a copy would drift from the checkout it backs up. That checkout
is the 2026-10-18 tree and nothing updates it, so the script and its
operator-state exporter went stale instead (the export failed every night). It
now installs the script and both helpers into `/usr/local/libexec` the same way
and carries the same staleness guard (see "The on-host copy").

It is also forced here. The backup host runs Rocky with SELinux enforcing,
where a systemd unit cannot exec a file labelled `user_home_t`:

```
avc: denied { execute } ... scontext=system_u:system_r:init_t:s0
                            tcontext=unconfined_u:object_r:user_home_t:s0
```

Running in place from a checkout under `/home` fails with `203/EXEC`. Anything under
`/usr/local/libexec` gets `bin_t` and works.

It runs as the backup host user (`User=xore`), not root — the SSH identity and the
`~/.ssh/config` aliases belong to that user. A
system unit with `User=` does not need lingering enabled, which a `--user`
timer would (`Linger=no` on this box).

```bash
systemctl start apiary-backup-essentials.service     # run now
systemctl list-timers apiary-backup-essentials.timer # when next
journalctl -u apiary-backup-essentials.service       # what happened
```

## Restoring

The archive is a plain tar.gz behind a symmetric GPG envelope on purpose: the
restore path must not need this repository, this script, or any tool that is
not already on a rescue system.

```bash
gpg -d apiary-essentials-<stamp>.tar.gz.gpg | tar xz -C /tmp/restore
cat /tmp/restore/MANIFEST.txt
```

Read `MANIFEST.txt` before you start and note what it does **not** list
(`homeserver/installer/` and `homeserver/es-operator-state/` were both
missing from the 2026-10-17 archive, #3709). A step whose source is absent is
skipped and recorded as a loss, not improvised.

Then, onto a rebuilt host:

0. **Re-clone the repository checkout first.** Every compose bind-mounts
   `/opt/stacks/apiary/...` (`/opt/stacks` is a symlink to
   `/var/dockge/stacks`), and the archive does not hold the checkout. The
   directory is usually not empty (it holds `logs/`), so clone with init and
   fetch, as the installer's `step_clone_repo` does:
   `git init; git remote add origin <repo>; git fetch origin main; git
   checkout -f -B main FETCH_HEAD`. Note the SHA, you need it for `GIT_SHA`.
**Before any of the below**, put the newest file in `homeserver/installer/`
back at the path you intend to pass to `scripts/install-homeserver.sh --config`.
The installer will not run without it, and it is not reconstructible from the
repository — `install-homeserver.conf.example` carries only placeholders.

1. **Stack `.env` files.** `install-homeserver.sh` does this itself (#4495):
   `step_restore_env_files` takes the newest `apiary-essentials-*.tar.gz.gpg` in
   `RESTORE_ARCHIVE_DIR` (default `/mnt/usb-recovery/apiary-backups`, the backup
   USB disk attached to the rebuilt host, which survives the reinstall), checks
   its `.sha256`, decrypts it with the passphrase in `BACKUP_PASSPHRASE_FILE`
   (default `/etc/apiary-backup.pass`, mode 0600, also in the password manager)
   and writes each `.env` with mode 0600. Mount the disk before the run. Nothing
   is fetched from another host; the old `BACKUP_HOST*` scp path is only a
   fallback when no local archive exists. By hand: copy each
   `homeserver/env/<stack>.env` back to
   `/var/dockge/stacks/<stack>/.env`. Restore ownership and mode
   (`root:deploy-runner`, `0600`). `ghidra.env` goes to
   `apiary/analysis/ghidra/.env`, with
   `/var/dockge/stacks/ghidra` a symlink to it. Never overwrite a live `.env`
   wholesale without reading it first — the same rule that applies to any
   edit on these hosts. Two keys are **not** in any archived `.env` and must
   be added: `GIT_SHA` (a build argument, #3315) in both
   `honeypot-dashboard/.env` and `honeypot-dashboard-backend/.env`; without
   it the built image reports revision `unknown`.
2. **Secrets.** `homeserver/secrets/<stack>/secrets/*` back to the matching
   `/var/dockge/stacks/<stack>/secrets/`. **The mode depends on who reads
   the file; `0600` root-only breaks two of them:**
   - `honeypot-keycloak` secrets (`postgres-password`,
     `admin-client-secret` -- the permanent master admin client since #3824):
     `root:root 0440`, directory `0750`
     (Postgres and Keycloak run as uid 1000).
   - `oidc-client-secret` (and `actor-assertion.key`) for `apiary-dashboard`:
     `github-deploy-runner:deploy-runner 0440`, directory
     `root:deploy-runner 0750`. The dashboard runs unprivileged and reads them
     through `group_add`; with `0600` every sign-in fails with `EACCES`,
     which the UI reports as the identity provider not answering.

   Not in the archive at all, and recreated by other means: the
   `auth-events-poller` client secret
   (`/var/dockge/stacks/auth-events-worker-secrets/client-secret`; recover it
   read-only from the Keycloak database, see the recovery runbook part 9) and
   the Keycloak login theme (step 4).
3. **WireGuard.** `homeserver/wireguard/wg0.conf` to `/etc/wireguard/`, `0600`
   root. Reusing the original private key means the derived public key still
   matches the peer record on the far side, so **the VPS needs no WireGuard
   change at all** for the tunnel to come back.
4. **Keycloak.** (A rebuilt host bootstraps on Compose, `--profile legacy`;
   where the swarm stack runs, scale `keycloak_keycloak` to 0 and use the task
   of `keycloak_postgres` instead, see `swarm/stacks/keycloak/README.md`.)
   Bring up `hp-keycloak-postgres` alone, then
   `gunzip -c keycloak/keycloak.sql.gz | docker exec -i hp-keycloak-postgres psql -U keycloak -d keycloak`.
   The dump is `--clean --if-exists`, so it drops and recreates. Start
   `hp-keycloak` only once the restore has finished. This is what saves the
   per-client OIDC secret resync that a fresh realm import otherwise forces —
   the clients come back with their original secrets, matching the ones in
   `vps/secrets/oidc/`.

   The login theme is **not** in the archive, and the compose bind-mounts it
   from `/var/dockge/stacks/honeypot-keycloak/theme/apiary/`. Stage it from
   the theme repository before starting Keycloak
   (`step_stage_keycloak_theme` in `scripts/install-homeserver.sh`: clone
   `auth-backend`, `rsync -a --delete themes/apiary/` into place).
5. **Volumes.** For each `homeserver/volumes/<name>.tar.gz`, with the stack
   stopped, create the volume and unpack into it through a networkless
   container. `<name>` is the **full real volume name** — the archive is
   written as `$volume.tar.gz` by `backup-essentials.sh`, so four of the
   five carry their Arcane project prefix
   (`honeypot-arcane_arcane-data.tar.gz`, and so on). Creating a
   short-named `arcane-data` volume instead would restore into a volume
   no stack is mounted against.
   ```bash
   docker volume create <name>
   docker run --rm --network none -v <name>:/dst -v "$PWD/homeserver/volumes:/src:ro" \
     busybox:1.36 tar -C /dst -xzf /src/<name>.tar.gz
   ```
   Never unpack into a running container's volume. Restore the Arcane volume
   (`honeypot-arcane_arcane-data`) **before** the first Arcane start. Volumes
   made this way carry no Compose labels, so Compose later warns `already
   exists but was not created by Docker Compose`; that is harmless.
   **Sensor settings**, before any sensor starts, as root and after
   `restore_owners homeserver`:
   ```bash
   cp -a homeserver/sensor-settings/* /opt/stacks/apiary/state/
   ```
6. **Technitium DNS.** `homeserver/technitium/*` back into the stack's
   `config/`, and `homeserver/technitium-stack/*` into the stack's folder. Query logs and stats DBs are not in the archive by design —
   they rebuild themselves as the server runs. Re-apply the admin password
   and upstream (DoH/DoT) settings if the config dir was not captured.
7. **Dashboard operator state.** Only if `MANIFEST.txt` lists
   `es-operator-state`. If it does not, there is nothing to restore and the
   state is lost (as in #3708); do not run the command below against an
   absent directory. With `honeypot-elk` up and healthy (it is,
   or will be, whatever this list gets to first) and the tool from this
   archive, put the documents back:
   ```bash
   python3 repo/scripts/es-operator-state-backup.py \
     --restore homeserver/es-operator-state
   ```
   It creates each index from its exported mapping, bulk-indexes the
   documents, and refreshes. It compares the answer with every document it
   sent, and names the first one that isn't confirmed. It refuses a bulk body it
   cannot parse, or that doesn't have the number of documents the manifest says,
   rather than half-restoring an index. An index whose export was cut off or
   failed makes it exit 1. And it leaves an existing index alone
   apart from the documents named in the file — so running it against a live
   cluster is safe, but there is no reason to. Rehearse it with
   `--into 'check-{index}'` first, which writes scratch indices you can count
   and then delete. See [Operator state](#operator-state) for what is in
   there and what is deliberately not.
8. **VPS.** `vps/env/vps.env` to `/root/vps/.env`; `vps/secrets/` and
   `vps/traefik/` back to `/root/vps/`; `vps/wireguard/wg0.conf` to
   `/etc/wireguard/`. The Traefik origin certificates matter — they are valid
   until 2028 and cannot be regenerated from this repo, which is why
   `deploy.yml` refuses to overwrite `traefik/` on a normal deploy.

   `install-vps.sh` does the `.env` and the certificate pair itself (#4517): its
   `restore-env` step runs `scripts/vps-restore-from-usb.sh`, which copies the newest
   archive from the homeserver's USB disk over WireGuard (`BACKUP_HOST` = the
   homeserver's tunnel address), checks its `.sha256`, decrypts it **on the VPS** with
   `/etc/apiary-backup.pass` (place it there, mode 0600, before the run) and
   installs `vps.env`, `origin.pem` and `origin-key.pem`. No folder is staged on any
   other host. Rehearse it without reinstalling anything:

   ```
   scripts/vps-restore-from-usb.sh --host <homeserver tunnel address> --user <user> \
       --key <key file> --dry-run
   ```

   It fetches, decrypts and checks the files in a private temp dir (certificate parses,
   the key matches it, `vps.env` has no `CHANGE_ME`), prints a summary without any
   secret value, and wipes the dir.

Then bring the stacks up. For a deliberate reset follow
[`STACK-REBUILD.md`](STACK-REBUILD.md)'s start order — `honeypot-elk`
healthy before `honeypot-init`, everything else after. For a lost `/var`
follow [`HOMESERVER-VAR-RECOVERY.md`](HOMESERVER-VAR-RECOVERY.md) instead:
the restore above gives you inputs, but the installer steps a fresh `/var`
needs (shared resources, enrichment directories, GeoIP profiles, backend ACLs,
`/var/image-sbom`, the `xore-zeek:local` image, GHCR credentials, CI-runner
re-registration) are in that runbook, not here.

Verify with `sudo python3 scripts/verify-stack.py`. It signs with the `diagnostics`
service identity (#4424; the key is root 0600 under
`/etc/apiary/service-identities`, restored with the essentials), asks the
backend's source-health directly (`docker exec` into the `backend-api_api` task, or
`--backend-url`) and exits nonzero when anything is wrong. It needs no token.

## The on-host copy

`scripts/backup-honeypot.sh` captures the same material on the homeserver
itself, into `/opt/backups/honeypot/<stamp>/`, on the `backup-honeypot.timer`
schedule. Same scope, same exclusions. It is faster to reach and useless if the
box dies; the two are complements, not alternatives.

It runs from a maintained copy (#4250): `sudo scripts/install-backup-timer.sh`,
run from a current checkout layout, installs `apiary-backup-honeypot.sh`,
`apiary-es-operator-state-backup.py` and `apiary-task-container.sh` into
`/usr/local/libexec` with a `.src-sha256` stamp each. Re-run it after a pull.
The script warns on stderr when a copy differs from the checkout named by
`REPO_DIR` in `/etc/default/honeypot-backup`, or, with no such checkout, when
the install is older than `STALE_AFTER_DAYS` (default 45);
`/usr/local/libexec/apiary-backup-honeypot.sh --check` reports it and exits 3
when stale. The exporter reads the operator-backup credential at
`/etc/apiary/es-clients/apiary-operator-backup.curlrc` (#3981).

Validate one with `scripts/verify-backup.sh <directory>`. A finished run holds a
`COMPLETE` file; one that did not finish holds `INCOMPLETE` and is refused.

## The benchmark work-area mirror

`/var/benchmarks` on the homeserver (sweep scripts, rosters, run-state
JSON, status markers — the same class of "irreplaceable, double-digit MB"
data #2985 lost once) is **not** in this backup. It is out of
scope on purpose: everything in it either belongs in git (drivers, rosters —
enforced separately) or is small run-state that changes every few minutes
while a sweep is live, which does not suit a daily archive
cycle.

**Mirror of record**: `~/apiary-bench-snapshots/homeserver-workarea/` on
this workstation (`hermes`) — not `xps13`,
which is retired and unroutable. Kept current by
`scripts/mirror-benchmark-workarea.sh`, pulled (never pushed — homeserver has
no SSH key back to hermes) every 2 hours by the
`apiary-benchmark-mirror.timer`/`.service` pair on this workstation.

```bash
scripts/mirror-benchmark-workarea.sh              # pull now
systemctl list-timers apiary-benchmark-mirror.timer
```

Restore is a plain reverse rsync — no GPG envelope, since this mirror holds
scripts and JSON, not secrets:

```bash
rsync -a ~/apiary-bench-snapshots/homeserver-workarea/ <dest>
```

Dry-run restore verified 2026-09-08 against a scratch directory: 5,489 files,
154 MB, transferred clean; a full non-dry-run copy into the same scratch
directory came back byte-identical to the source (`diff -rq`).

## Archive size

An archive was about 107 MB on 2026-11-18 and 153 MB on 2026-12-11, not the
single-digit megabytes the first version of this page promised (#4495). Where
the 153 MB went (2026-12-11, compressed sizes inside the outer archive):

| | | |
|---|---|---|
| `homeserver/volumes/honeypot-arcane_arcane-data.tar.gz` | 108 MB | Arcane's SQLite database (435 MB raw). The project and gitops-sync definitions are a small part of it; 129 MB is `vulnerability_reports`, 38 MB `activity_messages`, 33 MB `vulnerability_scan_items`, 27 MB `vulnerability_scans`, 20 MB `events` |
| `homeserver/technitium/` | ~119 MB raw | 107 MB `blocklists/` downloads and 8 MB `cache.bin`; no longer collected (this change) |
| `homeserver/es-operator-state/` | 7 MB compressed, nearly all of it the acknowledged alerts (#5385) | |
| canarytokens redis data | 8 MB | the token definitions |
| everything else (env, keycloak, repo, vps) | ~15 MB | |

Dropping the Technitium downloads is safe: `blocklist.config` names the lists
and Technitium fetches them again. The Arcane database is left whole on purpose:
the scan reports and activity log in it are rebuildable, but they sit in the same
SQLite file as the definitions, and pruning inside a database file that is
backed up while Arcane writes to it is a restore risk that a 100 MB archive
does not justify. If the archive size matters, the lever is Arcane's own
retention for scan reports.

## History

The Elasticsearch snapshot that `scripts/backup-honeypot.sh` used to take is
gone, for two reasons that happen to point the same way:

- It was the bulk ES data this backup is explicitly not meant to hold; the
  `honeypot-fs` repository it wrote into had reached 14 GB.
- **It had never once succeeded.** Every scheduled run since the timer was
  installed on 2026-08-16 failed with `curl: (22) ... error: 400` from the
  snapshot API. That call sat under `set -e`, so the run aborted right there —
  the volume archives never ran, retention never ran, and the service sat in
  `failed`. Seven consecutive days of "backups" held one config tarball, an
  empty `volumes/` directory and a zero-byte `elasticsearch-snapshot.json`.

Also found and worth knowing: `honeypot-keycloak/.env` carries a full set of
`RESTIC_*` variables pointing at `/mnt-2/apiary-keycloak`, but that repository
directory does not exist — and as of 2026-09-27 neither does `/mnt-2` itself,
which has been decommissioned, so the path cannot start working by accident.
Its password file (`secrets/restic-password`) does
not exist, `restic` is not installed on the homeserver and no unit references
it. It is dead configuration — no Keycloak restic backup has ever run. The
`keycloak.sql.gz` dump in both scripts here covers that gap.

All of the above is tracked in
[#1694](https://github.com/Xore/APIARY/issues/1694).

It is also why the operator-state documents were not left to a snapshot
(#3323). `docs/settings-operations.md` had claimed config and users were
"covered by whatever snapshot/backup policy this cluster's other
Elasticsearch-owned dashboard data already has". There was no such policy —
`GET _slm/policy` answered `{}` — so the claim described a backup that had
never existed, and the fourteen indices in [Operator state](#operator-state) were
in none. They are exported as documents now, which is both the thing that
actually works and the thing that cannot take the config backup down with it.
