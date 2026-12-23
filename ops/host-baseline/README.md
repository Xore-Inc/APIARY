# Host baseline

What every host gets, also after a reinstall:

```bash
sudo install -m 0600 malware-scan.conf /etc/apiary/malware-scan.conf   # from malware-scan.example.conf
sudo install -m 0600 faillock.conf /etc/apiary/faillock.conf           # from faillock.example.conf
sudo ops/host-baseline/install.sh                                      # or: updates | scanner | integrity | passwords | audit
sudo ops/alarms/install-unit-alarm.sh ops/alarms/hosts/<host>.txt
```

SSH is in [`ops/ssh`](../ssh/README.md).

| Part | When | Does | Off |
|---|---|---|---|
| security updates | nightly, about 04:15 | installs them, never restarts the host | `systemctl disable --now dnf-automatic.timer` |
| file integrity | nightly, about 05:15 | compares system files with the baseline | `… apiary-file-integrity.timer` |
| malware scan | nightly, about 02:15; Sunday everything | scans what changed, reports only | `… apiary-malware-scan.timer apiary-malware-scan-full.timer` |
| password rules | always | length for a new password; several wrong ones pause the account for a moment | `authselect disable-feature with-faillock` |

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
sudo /usr/local/libexec/apiary-host-guard ack integrity    # or: malware
```

`ack integrity` takes the current files as the new baseline, so look first. Do it
after a planned change of system files as well. A file replaced by a package
update is not reported: it still matches its package. The scanner never deletes,
moves or changes a file. Do not delete a finding either before it is clear what it
is ([`docs/INCIDENT-PLAN.md`](../../docs/INCIDENT-PLAN.md)).

Never scanned: captured samples, sandbox images and shares, container data,
search data, backups. The scan does not cross into another file system, and the
rest is `skip` in the private `malware-scan.conf`. Large build folders are
`weekly`: only the Sunday scan reads them. On a host with many files it stops after
`full-hours`, writes that into its journal and goes on from there a week later; it
fails when no pass was completed for 35 days.
