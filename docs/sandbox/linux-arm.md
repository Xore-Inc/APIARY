# Linux sandbox: the Debian ARM (arm64) guest (#4182)

The Linux sandbox route runs a second guest besides the Ubuntu desktop: a Debian 13
arm64 server, for ARM ELF samples (IoT/router malware, aarch64 builds). The run
option `guest_image: debian-arm64` picks it; the run dialog offers it as
"Debian 13 server (ARM64)" while the host's readiness probe reports it ready.

## Media and build

`sandbox/linux-arm/build-debian-arm-image.sh` on the homeserver, from a root shell:

    sudo bash sandbox/linux-arm/build-qemu-aarch64.sh          # once: the arm64 emulator
    sudo bash sandbox/linux-arm/build-debian-arm-image.sh [--seed 4192] [--from-stage fetch|install|realism|finish]

| Stage | What |
|---|---|
| emulator | EL10 ships `qemu-kvm` for x86_64 only. `build-qemu-aarch64.sh` builds QEMU's `aarch64-softmmu` from the release tarball at download.qemu.org, its signature checked with gpgv against the QEMU release key pinned by fingerprint (`CEACC9E1...F108B584`, www.qemu.org/download), libfdt from CRB (nothing else fetched). Installed root-owned under `/opt/apiary-qemu-aarch64`, the binary labelled `qemu_exec_t` so libvirt's sVirt confines it like `qemu-kvm`; `PROVENANCE` records version, tarball SHA-256 and configure line. UEFI firmware: Rocky's signed `edk2-aarch64` (CRB). |
| fetch | `debian-13.8.0-arm64-netinst.iso`, `SHA512SUMS`, `SHA512SUMS.sign` from cdimage.debian.org; gpgv against the Debian CD signing key pinned by fingerprint (`DF9B9C49EAA9298432589D76DA87E80D6294BE9B`, www.debian.org/CD/verify); the ISO's SHA-512 against the signed list. `provenance.txt`. |
| install | The Debian installer from that ISO, unattended (`guest/preseed.cfg.in` rendered from the persona: host name, user, time zone, a random password the build forgets), under the arm64 emulator (TCG, 4 vCPUs, UEFI). Packages from deb.debian.org through QEMU's user-mode network; apt checks the archive signatures. Standard system + SSH server + nginx-light, cron, git, gcc/make, python3, strace, ltrace, jq, tcpdump, curl, htop, smartmontools. The late command puts the console on the PL011, writes no DHCP client configuration (the runner sets 198.18.0.2; a DHCP DISCOVER on the bridge is an isolation alert, #4406), adds e1000e to the initramfs, removes shim's fallback from the removable boot path (each run starts from blank UEFI variables) and disables the apt and timesyncd timers that would phone out. About 75 minutes. |
| realism | The persona (`realism/generate_persona.py --os debian-arm64`): an Ampere Altra server of an invented organisation, its admin's account with months of shell history, scripts, notes, a crontab, known hosts, a web root and a backup log (`rootfs.tar`, numeric owners, backdated mtimes), unpacked with `virt-tar-in`; the HTTPS MITM mode's interception CA; then two offline boots with the guest clock set back (the install day, which also dates the installer's files and logs back to it, and yesterday), so journal, wtmp, logrotate and cron carry the persona's dates. |
| finish | `virt-sparsify`, SHA-256, installed as `base/debian-arm64.qcow2` (root 0444 on the read-only base mount, `seal-linux-base.sh`) with `.sha256`, `.persona.json`, `.provenance.txt`; image inventory (`image-inventory.py --image debian-arm64`). |

Nothing in the build runs a command of the arm64 image on the host: libguestfs's
appliance is x86_64, so every offline change is a file operation (copy, move,
chmod, link, write, tar-in); whatever must run inside the guest runs in the
emulated boots.

## Hardware identity

`sandbox/linux-arm/render-arm-domain.py` renders each run's libvirt domain (type
`qemu`, the emulator above): QEMU's arm64 `virt` board with GICv3, Neoverse N1
cores (the Altra's) as one socket, the persona's SMBIOS system/baseboard/chassis
strings (GIGABYTE), type 0 as a binary table without the "virtual machine"
characteristic, type 4/17 with the Altra and memory strings, ACPI OEM ids of the
vendor, a virtio-blk disk with the persona's serial (the arm64 UEFI firmware,
ArmVirtQemu, has no AHCI driver, so the board's own virtio disk is the only one it
boots from), an e1000e NIC with
a Dell OUI on `honeypot-sandbox` with the `honeypot-sandbox-strict` nwfilter, the
PL011 console to the run's log, no graphics, balloon or RNG.

Known limits: the guest is emulated (TCG), so it is several times slower than
hardware and a timing check sees it; the board is QEMU's `virt` (its device tree
and ACPI DSDT name it) and the disk is virtio; there is no display, so no live video.

## How a run uses it

`run-linux-sample.sh` with `guest_image: debian-arm64`: the same isolation gate,
INetSim/netgw gateway, bridge capture, Suricata, egress summary, kill switch and
export as the desktop. The overlay is prepared with guestfs-native operations only
(the runner files, the run options, `/etc/honeypot-sandbox-user` naming the persona
user the sample runs as, a longer runner timeout); the guest boots in about two
minutes before the window starts, and the host deadline is the duration plus 300
seconds. Windows files are classified statically (no Wine on arm64). URL runs and
live video are refused with their reasons (no browser, no display); the backend
refuses the same.

## Isolation proof and detonation proof

- `verify-linux-isolation.sh --guest --guest-image debian-arm64` (bridge gate plus
  the in-guest probe through the runner) before the first detonation, and as a row
  of `rebuild-netgw-images.sh` (`--linux-guests`, default `default debian-arm64`
  when the image is installed) for every network mode.
- Detonation proof: `sandbox/realism/proof/benign-elf.go`, built for arm64 by
  `build-proof-samples.sh` (benign: a marker file, `id`, `uname -a`, one HTTP
  request to `cdn-update.example.net`, which the fake internet answers).

## Anti-VM state

`sandbox/linux-arm/antivm-arm.sh OUT_DIR` boots the sealed image twice without a NIC
(QEMU's defaults, then the persona's identity) with `antivm-check.sh` as a oneshot
unit: **8 traced -> 4**. Hidden: systemd-detect-virt (`qemu`), DMI/dmidecode strings,
the ACPI `BOCHS` OEM id, VMware's vsock module. Still traced: the `virt` board's Red Hat
PCIe host bridge/root ports and QEMU subsystem ids, the virtio_blk/virtio_mmio modules,
uptime. QEMU's `max` CPU never hands over to the OS under this firmware, so both runs
use the Neoverse N1 model.

## Rebuild cadence

At each Debian point release (about every two months) and at least quarterly, with
a new persona seed; after a rebuild one isolation proof and one detonation before
relying on it. Debian 13 is supported until 2028 (LTS to 2030). The emulator is
rebuilt with each QEMU stable release (`--version`).

## The netgw gate's probe window (#4543)

The probe runs under the guest runner's window. On this emulated guest in tor mode it
finished just after the old 200 s window twice (guest exit 124, every egress check
passed, no `DONE`), which rolled the gate back. `--netgw-probe` runs may now ask for up
to 360 s (a detonation is still capped at 200 s; guest-runner.sh accepts the same 360 s, it had a 200 s cap of its own that turned the gate's 300 s into 120 s), the gate uses 300 s for this guest, and
the probe prints `TRUNCATED` when the window ends it, so a cut-off run is told apart from
a hung one. The `guest-probe-complete` check still needs `DONE`: a guest that does not
finish still fails the gate.
