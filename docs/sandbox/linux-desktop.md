# Linux sandbox: the desktop guest (#4182)

The Linux sandbox (`linux-sandbox` route) runs every sample, document and URL in a
**desktop** guest: Ubuntu LTS with the XFCE desktop, a generated persona signed in,
and the applications a person on such a machine has. The older console-only image
(`ubuntu-noble.qcow2`, direct kernel boot) stays installed as a fallback and is used
only when the desktop image is missing or `SANDBOX_LINUX_GUEST=headless` is set in
`/etc/default/honeypot-sandbox`.

## The image

| | |
|---|---|
| Base | Ubuntu 26.04 LTS cloud image from `cloud-images.ubuntu.com/releases/resolute/release/` (not the dailies). `SHA256SUMS` is checked with `gpgv` against Ubuntu's UEC image signing key `D2EB 4462 6FDD C30B 513D 5BB7 1A5D 6C4C 7DB8 7C81`, fetched from keyserver.ubuntu.com and re-checked by fingerprint; the image against `SHA256SUMS`. |
| Desktop | Xubuntu's minimal XFCE desktop (`xubuntu-desktop-minimal`) from the Ubuntu archive, LightDM auto-login to the persona user (uid 1000, real name, member of `adm cdrom sudo dip plugdev users lpadmin` like an installer-made user; a random password the build forgets). No screen locker, no blanking. |
| Office and apps | LibreOffice Writer/Calc/Impress (+ Python script provider), Evince, Mousepad, VLC, Ristretto, File Roller/Engrampa, p7zip, unrar (multiverse; its licence allows extraction use), Galculator, the XFCE screenshooter, default JRE, Python 3, curl, wget, OpenSSH client. |
| Browsers | Firefox from Mozilla's APT repository (`packages.mozilla.org`, key `35BA A0B3 3E9E B396 F59C A838 C0BA 5CE6 DC63 15A3`, pinned above Ubuntu's snap wrapper); Google Chrome from Google's APT repository (key `EB4C 1BFD 4F04 2F6D DDCC EC91 7721 F63B D38B 4796`). |
| Mail | Thunderbird from Mozilla's release tarball (Ubuntu ships it only as a snap; snapd is kept out of the image): `SHA512SUMS` checked against Mozilla's release key `14F2 6682 D091 6CDD 81E3 7B6D 61B7 B526 D98F 0353`, the tarball against `SHA512SUMS`. |
| Analysis tooling | strace, tcpdump, lsof, qemu-user-binfmt (ARM/MIPS ELF), Wine, Node.js, PHP, exiftool, pefile, xdotool/wmctrl (the interaction module finds windows with them; input goes through uinput). |
| Network | NetworkManager's "Wired connection 1": 198.18.0.2/24, gateway and DNS 198.18.0.1 (the route's INetSim or netgw gateway), IPv6 off. No DHCP client runs: the initramfs is built without dracut's `systemd-networkd` module (#4406), because its catch-all `DHCP=yes` profile sent one DISCOVER on the NIC at boot, which the host table drops and counts as an isolation alert. |
| Firmware | UEFI (OVMF), GRUB `quiet splash`, the cloud image's root label and serial console removed. |

The image is read-only: root `0444` on the read-only bind mount of
`/var/lib/honeypot-sandbox/base` (`seal-linux-base.sh`). Each run gets its own qcow2
overlay, which is destroyed when the run ends.

## Persona and decoy realism

`sandbox/realism/generate_persona.py --os ubuntu --seed 4190` generates an invented
persona (no real person, organisations on `.example`, no credentials): user, an
installer-style host name (`<user>-<Product>-<Model>`), an IANA time zone, a Dell
Precision/OptiPlex hardware identity, and the home directory's contents: `.odt`/`.ods`
/`.docx`/`.xlsx` documents, PDFs and a zip in Downloads, a to-do list and a contacts
CSV on the Desktop, a letterhead template, `.bash_history`, GTK `recently-used.xbel`,
file-manager bookmarks, an `ssh` `known_hosts`, Firefox history/cookies/form history,
Chrome history/bookmarks/downloads, and a Thunderbird mbox with an IMAP account that
names it. The build passes `--reference <yesterday>`, so the newest file, mail and
visit are always a day old.

The build then boots the image twice **offline** (no NIC), its clock set back with
libvirt's variable clock offset: first to the persona's install day, where the real
session starts and LibreOffice, Firefox, Chrome and Thunderbird each run once and
create their own profiles; then to yesterday, where the generated data goes into those
profiles and the home directory with the persona's timestamps and a few documents are
opened. The journal, `wtmp` and the applications' own state therefore carry those
dates. Afterwards the build removes its own unit, scripts and persona data, dates the
package installation to the persona's install day, and empties `machine-id`.

## Hardware identity and anti-VM

`sandbox/linux-desktop/render-linux-domain.py` renders every guest's libvirt domain
from the persona: SMBIOS BIOS/system/baseboard/chassis strings, the SATA disk's
IDENTIFY model and serial, an e1000e NIC with Dell's OUI (`00:1a:a0`, the last three
octets per run), KVM's CPUID signature hidden, the CPUID hypervisor bit cleared,
host-passthrough CPU, no balloon, guest agent channel, virtio device or RNG, VMware's
backdoor port off. The display adapter is always present (X needs one); VNC is
attached on loopback only for live video, and the USB tablet only when the analyst has
control (its USB strings name QEMU).

`sandbox/linux-desktop/antivm/antivm-compare.sh OUT_DIR` measures it: a throwaway
overlay gets `virt-what`, `dmidecode`, `pciutils` and `cpuid` from the archive and
`antivm-check.sh`, and boots offline once with QEMU's plain identity (`--plain`) and
once with the persona's. Checks: systemd-detect-virt, virt-what, CPUID hypervisor
bit and vendor leaf, CPU model string, DMI strings, dmidecode type 1, PCI vendors and
QEMU subsystem ids, MAC OUI, disk model, input device names, ACPI table OEM ids, the
kernel's hypervisor line, clocksource, paravirt modules, `/sys/hypervisor`,
`/proc/scsi`, the DRM card vendor.

Measured on image `ef0cf4dd` (2026-12-04): QEMU's plain identity **14 traced**, the
persona's **7 traced**.

Remaining tells (#4182, 2026-12-06), measured with the 25-check `antivm-check.sh`
(which now also checks CPU count, RAM, disk size and uptime) on the current image:
**11 traced -> 7** in a run's identity. Fixed: `systemd-detect-virt` (`vm-other`:
SMBIOS type 0 is now a binary table without the "virtual machine" characteristic,
`--type0-file`), `virt-what` (`redhat`: SMBIOS type 4/17 carried RHEL QEMU's "Red Hat"
manufacturer), the ACPI `BOCHS` OEM id (`x-oem-id` of the vendor), the VMware
VMCI/vsock modules (`guest/files/blacklist-hypervisor.conf`, installed per run and in
new builds), 2 -> 4 vCPUs (one socket) and 4 -> 8 GiB in runs. Still traceable: the VGA
adapter (1234:1111, the `bochs` DRM driver and card vendor) and the chipset's QEMU PCI
subsystem ids, which this QEMU cannot change, uptime (cold boot per run) and the disk
size until the image is grown (`grow-desktop-disk.sh`, 120 GB; new builds start
there). `--video ramfb` removes the PCI display adapter entirely (4 traced) but OVMF
then gives 800x600 only, a worse tell, so runs keep the VGA head. Details and the
cross-image table: [guest-images.md](guest-images.md).

## How a run uses it

`run-linux-sample.sh` picks the desktop image when it is installed (with its
`.persona.json` sidecar), renders the domain, and boots it with the same network,
nwfilter, isolation gates, per-mode netgw gateway, captures, kill switch, live view
and recording as before. The guest runner (`guest-runner.sh`) waits for the persona's
XFCE session and runs the sample as that user (`no_new_privs`, under `strace -ff`):

- **Programs and scripts** (ELF, shell, Python, Node, PHP): as before, now in the
  session's environment.
- **Documents** (`.odt`/`.ods`/`.odp`, `.docx`/`.docm`/`.xlsx`/`.xlsm`/`.pptx`):
  the backend classifies OpenDocument and Office Open XML packages as `odf`/`ooxml`
  (dynamic, cross-platform); the guest opens them in LibreOffice. LibreOffice's macro
  security is "Medium" (it asks), so the simulated user's "Enable Macros" decides
  whether a macro runs.
- **URLs** (#4221): the route takes URL targets; the browser is the run's choice of
  what the image's inventory lists (Firefox, Google Chrome).

The process tree in the report comes from the strace files (who started whom, what
each process ran); files from the before/after listing; flows from the host capture.

### Interaction

`guest-interact.py --desktop` (the #4227 module, desktop mode) is a person at the
desk: a uinput keyboard and absolute pointer, windows found through xdotool/wmctrl.
It answers LibreOffice's macro warning with "Enable Macros" (or "Disable Macros" when
the run's automation profile says not to), gives other question dialogs their default
button, opens what the browser saves to `~/Downloads` (documents in LibreOffice,
executables and scripts run, under strace), and in between moves the pointer, scrolls
and types a few undone words. On the desktop a document or URL run gets it by default;
`interactivity: off` turns it off.

## Building and rebuilding

    sudo SANDBOX_UBUNTU_MIRROR=de.archive.ubuntu.com \
      bash sandbox/linux-desktop/build-desktop-image.sh [--seed 4190] [--from-stage packages|realism|finish]

on the homeserver (stages cached under `/var/lib/honeypot-sandbox/build-desktop`,
root-only). It installs `ubuntu-desktop.qcow2` with its `.sha256` and `.persona.json`
sidecars, seals the base directory and writes the image's inventory (the run dialog's
Applications tab, #4224: each visible menu entry with its package version and
maintainer, Thunderbird's version from its `application.ini`, the browsers by
package). Run it from a root shell (`sudo bash`), not a systemd transient unit: passt,
libguestfs' network for the package step, fails in the latter's SELinux context.

**Cadence:** rebuild monthly (Firefox and Thunderbird release every four weeks, Chrome
every four, Ubuntu security updates continuously), at each Ubuntu point release, and
whenever a browser the runs depend on reaches end of life. The persona's dates follow
the build day, so a rebuild never looks stale. Ubuntu 26.04 LTS is supported until
2031; move to the next LTS within six months of its release (change
`SANDBOX_DESKTOP_RELEASE`/`SANDBOX_DESKTOP_VERSION`). After a rebuild, run
`antivm-compare.sh` and one document and one URL run before relying on it.
