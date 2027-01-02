---
title: Restore from a backup
description: Get back one file, the accounts, or a whole server.
---

The nightly archive brings back your settings, keys, accounts and dashboard entries. Captured events aren't in it: a rebuilt system starts empty. [Back up](back-up.md) lists everything it holds.

| What happened | Go to |
|---|---|
| One file or setting is lost | [Open the archive](#open-the-archive) |
| Accounts or sign-in are damaged | [Restore the accounts](#restore-the-accounts) |
| Settings in the dashboard are gone | [Restore the dashboard entries](#restore-the-dashboard-entries) |
| The home server or its disk is lost | [Rebuild the home server](#rebuild-the-home-server) |
| The public server is lost | [Rebuild the public server](#rebuild-the-public-server) |
| Swarm reports no leader | [Lost quorum](../../ops/swarm/README.md#runbook-lost-quorum) |

> [!NOTE]
> The whole rebuild was last done by hand in October 2026, before most stacks moved to Swarm. Read each step before you run it.

## Open the archive

You need the USB disk with the archives and the passphrase from your password manager.

1. Find the newest archive and check that it isn't damaged:

   ```bash
   cd /mnt/usb-recovery/apiary-backups
   ls -1 *.gpg | tail -1
   sha256sum -c apiary-essentials-<stamp>.tar.gz.gpg.sha256
   ```

   You should see `OK`.

2. Unpack it into a folder that only root can read:

   ```bash
   sudo install -d -m 700 /root/restore
   sudo sh -c 'gpg -d /mnt/usb-recovery/apiary-backups/apiary-essentials-<stamp>.tar.gz.gpg | tar xz -C /root/restore'
   ```

   `gpg` asks for the passphrase. Type it there, never into a command.

3. Read what the archive lacks:

   ```bash
   sudo cat /root/restore/MANIFEST.txt
   ```

Now copy back what you need. Compare it with the live file first, and keep the live one as a copy.

> [!WARNING]
> The folder holds every key of the system. Delete it when you're done: `sudo rm -rf /root/restore`.

## Restore the accounts

This replaces all accounts and sign-in settings with those from the archive. Nobody can sign in while it runs.

1. Stop Keycloak. Its database keeps running:

   ```bash
   sudo docker service scale keycloak_keycloak=0
   ```

2. Load the dump:

   ```bash
   db=$(sudo docker ps -q --filter label=com.docker.swarm.service.name=keycloak_postgres)
   sudo sh -c "gunzip -c /root/restore/homeserver/keycloak/keycloak.sql.gz | docker exec -i $db psql -q -v ON_ERROR_STOP=1 -U keycloak -d keycloak"
   ```

   It should end without `ERROR`.

3. Start Keycloak, and sign in to the dashboard to check:

   ```bash
   sudo docker service scale keycloak_keycloak=1
   ```

## Restore the dashboard entries

This puts back settings, canarytokens, blocked addresses and the other [entries in the backup](back-up.md#what-people-entered-in-the-dashboard). A document that exists in both places is overwritten.

The account the backup uses can only read. Write the name and password of an account that may write to `dashboard-*` into a file for `curl`:

```bash
sudo install -m 600 /dev/null /root/restore/writer.curlrc
sudoedit /root/restore/writer.curlrc     # user = "<name>:<password>"
```

Rehearse it first. This writes to test indices named `check-…`:

```bash
sudo ES_CURL_CONFIG=/root/restore/writer.curlrc python3 -I /root/restore/repo/scripts/es-operator-state-backup.py \
  --restore /root/restore/homeserver/es-operator-state --into 'check-{index}'
```

The command fails and names the index when something isn't confirmed or the archive lacks part of it. If the numbers are right, delete the test indices and run it again without `--into`.

## Rebuild the home server

You need the USB disk, a fresh [supported system](../HOMESERVER-DISK-LAYOUT.md), and a second computer with a copy of this repository.

1. **Open the archive** on the new system, as above. Mount the USB disk at `/mnt/usb-recovery`.

2. **Put back the keys and identities.** Owners and rights are kept:

   ```bash
   cd /root/restore/homeserver
   . /root/restore/repo/scripts/lib/backup-collect.sh && restore_owners .
   install -d -m 755 /etc/apiary && install -d -m 700 /etc/wireguard
   tar -C etc-apiary -cf - . | tar -C /etc/apiary -xpf -
   tar -C backend-tls -cf - . | tar -C /etc/apiary -xpf -
   tar -C wireguard -cf - . | tar -C /etc/wireguard -xpf -
   [ ! -d etc-apiary-rules-publish ] || { install -d -m 700 /etc/apiary-rules-publish &&
     tar -C etc-apiary-rules-publish -cf - . | tar -C /etc/apiary-rules-publish -xpf -; }
   ```

   `restore_owners` gives every file the owner and the mode it had, and says so when it can't. With the old tunnel keys, the public server needs no change.

3. **Give the installer its answers and the passphrase.** Take the newest file from `installer/`:

   ```bash
   ls -t installer/
   install -m 600 installer/<file> /etc/apiary/install-home.conf
   install -m 600 /dev/null /etc/apiary-backup.pass
   vi /etc/apiary-backup.pass
   ```

4. **Run the installer** from a fresh copy of this repository:

   ```bash
   scripts/install.sh --profile home
   ```

   It installs Docker, connects the tunnel, restores the `.env` files from the USB disk and prepares the folders. At the end it lists every step that failed. You can start it again: finished steps are skipped.

5. **Join the Swarm** from the second computer. Other managers still hold all services and secrets:

   ```bash
   ops/swarm/swarm-membership.sh join homeserver
   ops/swarm/swarm-membership.sh labels
   ops/swarm/swarm-membership.sh status
   ```

   The home server joins paused, so nothing starts yet. If no other manager is left, create a new Swarm and then each secret:

   ```bash
   cd /root/restore/homeserver/swarm-secrets
   for name in *; do docker secret create "$name" "$name" >/dev/null; done
   ```

   Do the same with `vps/swarm-secrets`. `MANIFEST.txt` names the few that are missing; the README beside each stack file says how to make them.

6. **Put back the private settings of the sensors.** Without it, a sensor keeps its ports closed:

   ```bash
   cp -a /root/restore/homeserver/sensor-settings/* /opt/stacks/apiary/state/
   ```

   Then **restore the volumes** while nothing uses them:

   ```bash
   cd /root/restore/homeserver/volumes
   for file in *.tar.gz; do
     docker volume create "${file%.tar.gz}" >/dev/null
     docker run --rm --network none -v "${file%.tar.gz}:/to" -v "$PWD:/from:ro" busybox:1.36 tar -C /to -xzf "/from/$file"
   done
   ```

7. **Let the services start:**

   ```bash
   docker node update --availability active <name of the home server>
   ```

   Stacks that don't exist yet come from the second computer: `ops/swarm/stackctl.py ensure`.
   If Arcane came back empty, add `--follow newest` to the first one. Without it, an empty Arcane counts
   as a new installation and gets the [approved versions](../MODULES.md#newest-or-approved).

8. **Restore the [accounts](#restore-the-accounts) and the [dashboard entries](#restore-the-dashboard-entries).**

9. **Set up what the installer leaves out:** the [backup](back-up.md#set-it-up-on-a-new-backup-host) if this was the backup host, the [CI runners](../CI-CD.md), and the DNS zones from `technitium/`.

### If only `/var` is lost

Docker, all stacks and the sandboxes are on `/var`. The system, `/etc` and `/home` may still be fine.

1. Don't write to the lost disk. Look at it first with `lsblk -f` and, for XFS, `xfs_repair -n <device>`. The `-n` matters: it only looks.
2. If it can't be saved, make a new file system and enter its new UUID in `/etc/fstab`.

   > [!CAUTION]
   > `mkfs` deletes everything on the device. Check its size and model with `lsblk -o NAME,SIZE,MODEL,LABEL` first. Names like `sdb` can change at every start.

3. Restart the server. Then follow the steps above from step 1. Skip step 2, because `/etc` survived.

## Rebuild the public server

The installer fetches the archive from the home server through the tunnel.

1. Put the passphrase in `/etc/apiary-backup.pass` on the new server, with mode `600`.
2. Put your answers in `/etc/apiary/install-vps.conf`. The [example](../../scripts/install-vps.conf.example) explains each line.
3. Try the restore without changing anything:

   ```bash
   scripts/vps-restore-from-usb.sh --host <tunnel address of the home server> --user <user> --key <key file> --dry-run
   ```

   It checks the archive, the settings and the certificate, and shows no secret.

4. Run the installer:

   ```bash
   scripts/install.sh --profile vps
   ```

5. Join the Swarm from the second computer: `ops/swarm/swarm-membership.sh join vps`, then `labels`.

## Check that it worked

On the home server:

```bash
sudo python3 scripts/verify-stack.py
```

It should end with `failures: []`. That covers Elasticsearch, the log reader and every sensor.

Also check these by hand:

- You can sign in to the dashboard.
- **Events** shows entries that are newer than the rebuild.
- `docker node ls` shows every server as `Ready`.
- `scripts/backup-essentials.sh --check` succeeds after the next backup.

Then delete `/root/restore`.

## If it fails

| What you see | Reason and fix |
|---|---|
| `gpg: decryption failed: Bad session key` | Wrong passphrase. Use the one saved with the backup host |
| Every sign-in fails, the log shows `EACCES` | A secret file has the wrong rights. Unpack with `tar -xp` as root, so they are kept |
| Sensors run, but events lack a country or the attacker's address | The folders of the enrichment job aren't writable. Run the installer again with `--force-rerun-from pin-deploy-runner-gid` |
| `_geoip_database_unavailable` | The location database arrived after Elasticsearch started. Run the installer again with `--force-rerun-from geoip-reload-es` |
| A name inside a container can't be found after joining the Swarm | Run `ops/swarm/container-dns.sh rejoin`, then `check` |
| A service stays at `0/1` | `docker service ps --no-trunc <service>` names the reason. Often a volume or a secret is missing |
