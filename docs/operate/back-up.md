---
title: Back up
description: What the daily backup holds, how to check it, and how to set it up.
---

A backup runs every night. It holds what nobody can make again: keys, passwords, accounts, settings. It doesn't hold captured data, so a restored system starts with an empty history.

A second machine, the backup host, collects the files from the home server and the public server. It encrypts them and writes one archive to the USB disk on the home server. That disk survives a new installation.

## Check that it works

On the backup host:

```bash
scripts/backup-essentials.sh --check
```

You should see `newest essentials archive is … old — OK`. The command fails if the newest archive is missing, is older than 48 hours, or if the installed script is out of date.

To see the archives, or the result of the last run:

```bash
scripts/backup-essentials.sh --list
journalctl -u apiary-backup-essentials.service -n 40
```

A failed run also raises an alarm.

## Back up now

```bash
sudo systemctl start apiary-backup-essentials.service
```

Do this before you replace a disk, reinstall a host or change accounts. To see what would be collected without writing anything, run `scripts/backup-essentials.sh --dry-run`. It takes about two minutes.

## What is in it

| Folder in the archive | What it holds |
|---|---|
| `homeserver/env/`, `homeserver/secrets/` | Settings and secret files of the stacks |
| `homeserver/etc-apiary/`, `homeserver/backend-tls/` | Identities, certificates, the users of Elasticsearch, keys for outside services |
| `homeserver/swarm-secrets/`, `vps/swarm-secrets/` | The values of the Swarm secrets, one file each |
| `homeserver/etc-apiary-rules-publish/` | Catalogue and deny list of the rules publisher, without its token |
| `homeserver/keycloak/` | All accounts, as a database dump |
| `homeserver/es-operator-state/` | What people entered in the dashboard, see below |
| `homeserver/sensor-settings/` | Private settings of the sensors |
| `homeserver/volumes/` | Dashboard state, Arcane, EveBox, canarytokens |
| `homeserver/wireguard/`, `vps/wireguard/` | The keys of the tunnel |
| `homeserver/technitium/`, `homeserver/technitium-stack/` | Settings and zones of the DNS server, and its Compose file |
| `homeserver/installer/` | Your answers for the installer |
| `vps/env/`, `vps/secrets/`, `vps/traefik/` | Settings, sign-in keys and certificates of the public server |
| `repo/` | This documentation and the scripts, so you can read them without GitHub. `repo/modules/` adds the runbooks of the backend, analysis and sandbox parts |

`MANIFEST.txt` in the archive says whether it is complete, and which Swarm secrets it lacks. Those belong to jobs that weren't running.

If something important is missing, the archive is still written, but the run fails and names it. That covers the installer's answers, the settings, `/etc/apiary`, the Swarm secrets, the tunnel keys, the accounts, the dashboard entries, the sensors' settings, the volumes, the list of owners and the runbooks of the other repositories.

### What people entered in the dashboard

| Index | What it holds |
|---|---|
| `dashboard-config-v1` | Settings of the system |
| `dashboard-users-v1` | Personal settings |
| `dashboard-alert-state-v1` | Alerts that somebody acknowledged or reviewed |
| `dashboard-canarytokens-v1` | Canarytokens |
| `dashboard-credentials-v1` | Bait accounts |
| `dashboard-ip-block-v1` | Addresses blocked by hand |
| `dashboard-reports-definitions-v1` | Report settings |
| `dashboard-workbench-recipes-v1` | Analysis recipes |
| `dashboard-run-subscriptions-v1` | Which finished runs each account follows |
| `dashboard-workbench-run-notes-v1` | Notes on analysis runs |
| `dashboard-ml-anomaly-ack-v1` | Notes on anomalies |
| `dashboard-problem-reports-v1` | Reported problems |
| `dashboard-alert-windows-v1` | Maintenance windows for alerts |
| `dashboard-sensor-catalog-v1` | Descriptions of add-ons from an additional source |

## What isn't in it

| Left out | Why |
|---|---|
| Events in Elasticsearch, network recordings, sensor logs | Captured data, many gigabytes |
| Captured files | Malware doesn't belong in a backup you may open anywhere |
| Images of the sandbox machines, AI models, container images | Can be made or loaded again |
| `dashboard-payload-inventory-v1`, `dashboard-payload-bytes-v1`, `dashboard-static-analysis-v1` | Computed again from the captured files |
| `dashboard-generated-reports-v1`, `dashboard-workbench-runs-v1`, `dashboard-workbench-comparisons-v1` | Results you can produce again |
| `dashboard-run-updates-v1` | The list of finished runs an account follows; it fills again |
| `dashboard-port-demand-v1` | Counted every day from the captured connections |
| `dashboard-bff-v1-*`, `dashboard-intelligence-archive-v1` | Sign-in log and outside lists |

## The passphrase

Every archive is encrypted with one passphrase. The backup host keeps it in `/etc/apiary-backup.pass`.

> [!WARNING]
> Keep a copy in your password manager. Without it, nobody can open the archives.

## How long archives stay

The newest 30 stay, plus the first one of each month for a year. See what the next run would delete:

```bash
scripts/backup-essentials.sh --prune-dry-run
```

## Set it up on a new backup host

The host needs `gpg`, the SSH names `homeserver` and `vps`, and root rights without a password on the home server.

1. Get an up-to-date copy of this repository.
2. If archives exist already, write their passphrase to `/etc/apiary-backup.pass`. The installer won't make a new one while old archives exist.
3. Run the installer:

   ```bash
   sudo scripts/install-backup-essentials.sh
   ```

4. Save the passphrase it prints.
5. Start a backup and check it, as above.

Run the installer again whenever the backup scripts change. The timer uses a copy in `/usr/local/libexec`, and the check tells you when that copy is old.

## The quick copy on the home server

The home server also writes a copy to `/opt/backups/honeypot` each night. It's quicker to reach but is lost with the server, and it lacks `/etc/apiary` and the Swarm secrets. Test one with `sudo scripts/verify-backup.sh <folder>`. It refuses a copy from a run that failed, so restore from the newest folder that holds a `COMPLETE` file. Set it up with `sudo scripts/install-backup-timer.sh`.

## Next

[Restore from a backup](restore.md)
