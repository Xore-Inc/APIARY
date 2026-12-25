# Host baseline

What every host gets, also after a reinstall:

```bash
sudo install -m 0600 malware-scan.conf /etc/apiary/malware-scan.conf   # from malware-scan.example.conf
sudo install -m 0600 faillock.conf /etc/apiary/faillock.conf           # from faillock.example.conf
sudo ops/host-baseline/install.sh                                      # or: updates | scanner | integrity | passwords | audit
sudo ops/alarms/install-unit-alarm.sh ops/alarms/hosts/<host>.txt
```

SSH is in [`ops/ssh`](../ssh/README.md).

On a host whose PAM files no authselect profile manages, `passwords` adds the
lockout lines itself ([`pam-faillock.sh`](pam-faillock.sh)). It changes nothing
and fails when a file is not the package's, when the module is missing, or when
`faillock.conf` would lock root too.

Way back: put `system-auth.before-apiary` and `password-auth.before-apiary`
back, from a root session or at the console with root's password. Two failures
to know:

- Without `pam_faillock.so` every sign-in fails, root's key and `sudo` too. The
  script checks for it before it writes, and it comes with the `pam` package, so
  this takes a broken package.
- If `/run/faillock` is a plain file instead of a folder, every password sign-in
  is refused, root's at the console too. Keys and `sudo` keep working: remove
  that file.

| Part | When | Does | Off |
|---|---|---|---|
| security updates | nightly, about 04:15 | installs them, never restarts the host | `systemctl disable --now dnf-automatic.timer` |
| file integrity | nightly, about 05:15 | compares system files with the baseline | `… apiary-file-integrity.timer` |
| malware scan | nightly, about 02:15; Sunday everything | scans what changed, reports only | `… apiary-malware-scan.timer apiary-malware-scan-full.timer` |
| password rules | always | length for a new password; several wrong ones pause the account for a moment (root is never paused, SSH keys are not affected) | `authselect disable-feature with-faillock`; without an authselect profile, put `system-auth.before-apiary` and `password-auth.before-apiary` back |

## Updates that stay planned

Docker, containerd, the kernel, the boot loader, libvirt, QEMU, graphics drivers
and firewalld (its package restarts the service, which drops the container
rules). The list is `excludepkgs` in `automatic.conf`.

## Weekly report

`apiary-watch@host-updates` on the backup host keeps one issue, label
`host-updates`: which host waits for a restart or has a security update older
than 14 days. On the host, with names:

```bash
sudo /usr/local/libexec/apiary-host-updates
```

Plan both in a window, one host at a time: `dnf upgrade --security
--setopt=excludepkgs= --disableexcludes=all PACKAGE`, then restart.

## A check found something

The unit fails and stays failed until somebody looked. The issue names the unit
only.

```bash
sudo /usr/local/libexec/apiary-host-guard show
sudo /usr/local/libexec/apiary-host-guard ack integrity --seen ID    # or: ack malware
```

`ack integrity` takes the current files as the new baseline, so look first. It
needs the `integrity_seen` id that `show` printed (or that a refused `ack`
printed): it checks once more and accepts only if nothing is new and nothing
listed changed again. Every baseline is logged with its account in
`/var/lib/apiary-host-guard/acknowledged.log` and `history.log`, also with
nothing open.

### Planned installs announce their files (#5178)

The installers call `apiary-host-guard announce` before they write (the helper is
`scripts/lib/announce.sh`). A change is then listed as planned and does not fail
the run, if it is exactly what was announced within the last day: content, mode,
owner, link target, and reached from the baseline through announced writes only.
So a change before or after an install, an earlier version put back by hand, or
an added setuid bit is still a finding, and a finding that is already open stays.
Changes made by hand announce nothing and are reported. What this does not do:
whoever is root can announce, acknowledge or replace the check itself, and an
installer run from a changed checkout announces the changed file. File
capabilities and extended attributes are not watched at all.

After a planned change that announced nothing, look and acknowledge as above. A file replaced by a package
update is not reported: it still matches its package. Where `rpm` compares
nothing (`%ghost` files such as `fstab`, `hostname`, `crypttab` or the PAM links,
and configuration it skips, such as the account files), a change is reported
even after an update. The extracted certificate bundles are the exception: they
are taken on the package's word, and a new trust anchor is reported as a new file.
A hash-named link there counts only while it points into those bundles.

Under `/boot` the kernel files are compared with the copies their package verifies
under `/lib/modules`. An initramfs, `grub.cfg` and the boot loader entries are
made on the machine: a change is accepted only within 15 minutes after an install
of that kernel (or of dracut) in the package log, is written to `history.log` and
the journal, and is reported otherwise. So a kernel update may still raise one
such finding, and so does an update of firmware or microcode that rebuilds the
initramfs of older kernels. Not covered: `grubenv`, which every boot rewrites. The scanner never deletes,
moves or changes a file. Do not delete a finding either before it is clear what it
is ([`docs/INCIDENT-PLAN.md`](../../docs/INCIDENT-PLAN.md)).

Never scanned: captured samples, sandbox images and shares, container data,
search data, backups. The scan does not cross into another file system, and the
rest is `skip` in the private `malware-scan.conf`. Large build folders are
`weekly`: only the Sunday scan reads them. On a host with many files it stops after
`full-hours`, writes that into its journal and goes on from there a week later; it
fails when no pass was completed for 35 days.
