# Sandbox guest images: inventory, anti-VM state and renewal (#4182)

Every detonation guest image, where its media came from, how it is rebuilt, how
it looks to a sample that checks for a sandbox, and when it has to be renewed.
Per-image detail: [windows/golden-image-rebuild.md](windows/golden-image-rebuild.md),
[windows/decoy-realism.md](windows/decoy-realism.md),
[cape/golden-image-rebuild.md](cape/golden-image-rebuild.md),
[linux-desktop.md](linux-desktop.md), [linux-arm.md](linux-arm.md),
[android.md](android.md).

## The images

| Image | Route / `guest_image` | Media (verified) | Licence | Build |
|---|---|---|---|---|
| Windows 11 Pro 26H2 + Office H&B 2019 | windows-sandbox / `win11` | Microsoft ISO, SHA-256 equal to the download page's | Xore's retail keys, Licensed (Office too) | Packer, `build-sandbox.sh` |
| Windows 10 Pro 22H2 | windows-sandbox / `win10` | Microsoft ISO, SHA-256 equal to the download page's | Xore's retail key, Licensed; Office installed, unlicensed (the retail Office key covers one PC) | Packer |
| Windows Server 2025 Datacenter | windows-sandbox / `server2025` | Microsoft evaluation ISO | evaluation, expires 2027-05-30 | Packer |
| Windows 11 Enterprise (CAPE) | cape | Microsoft evaluation ISO | evaluation, expires 2027-02-27 | Packer (`win11-cape.pkr.hcl`) |
| Ubuntu 26.04 LTS desktop (XFCE) | linux-sandbox / `default` | Ubuntu cloud image, `SHA256SUMS` gpgv-verified | free | `linux-desktop/build-desktop-image.sh` |
| Debian 13 arm64 server | linux-sandbox / `debian-arm64` | Debian netinst ISO, `SHA512SUMS.sign` gpgv-verified (Debian CD key `DF9B9C49...6294BE9B`) | free | `linux-arm/build-debian-arm-image.sh` |
| Android 14 (AOSP emulator image) | linux-sandbox / `android14` | Google SDK repository: `system-images;android-34;default;x86_64` r4, emulator 37.3.10; SHA-1 from Google's manifest | Android SDK licence terms | `linux-android/android-guest.sh build` |

All golden images are root-owned and read-only (0444; the Linux bases on the
read-only bind mount of `/var/lib/honeypot-sandbox/base`, the Windows goldens on
the read-only `/var/dockge/sandbox/golden-images`, the Android AVD in a root 0555
directory) with a `.sha256`/`SHA256SUMS` beside them. Every run boots a disposable
copy (qcow2 overlay, or a reflink copy for the Android AVD).

## Isolation and detonation proofs of the new guests (2026-12-06)

| Guest | Isolation proof (bridge gate + in-guest probe) | Detonation proof |
|---|---|---|
| Debian arm64 | `verify-linux-isolation.sh --guest --guest-image debian-arm64`: PASS, 0 packets off the bridge | `benign-elf-arm64` through the runner: ran natively as the persona user (`uname`: aarch64), marker file, `id`/`uname` children, HTTP 200 from INetSim for `cdn-update.example.net`, egress 0 |
| Android 14 | `verify-linux-isolation.sh --guest --guest-image android14`: PASS (119 checks), 0 packets off the bridge | `apiary-test.apk` through the runner: installed, launched, `APIARY-TEST` in logcat, marker in its data directory, DNS + HTTP 200 from INetSim, egress 0 |

## Rebuild and renewal cadence

| Image | Expires | Renewal | Cadence |
|---|---|---|---|
| win11 | never (retail, Licensed) | none; a rebuild reactivates online on the same hardware identity (`render-domain.py` from the persona) | quarterly (cumulative updates are not applied inside a golden), and with each new Windows 11 ISO |
| win10 | never (retail, Licensed) | as win11 | quarterly; Windows 10 22H2 receives no feature updates |
| server2025 | 2027-05-30 | rebuild from the evaluation ISO by 2027-05-16 | every 180-day evaluation, two weeks before expiry |
| CAPE win11 | 2027-02-27 | rebuild by 2027-02-13 ([cape/golden-image-rebuild.md](cape/golden-image-rebuild.md)) | every 90 days |
| Ubuntu desktop | Ubuntu 26.04 supported to 2031 | none | monthly, at each point release, on a browser end of life |
| Debian arm64 | Debian 13 supported to 2028 (LTS 2030) | none | at each Debian point release (about every two months), at least quarterly |
| Android 14 | none | none | when Google publishes a new revision of the system image or a new stable emulator, at least quarterly |

Every rebuild takes a new persona seed (a fixed profile can be fingerprinted
across versions), reruns the image's anti-VM check below, one isolation proof and
one detonation before it is relied on. The readiness probe reports each image
(`guest_images`), and a Windows evaluation within 14 days of expiry as a warning.

## Anti-VM checks (before / after)

Detection tools are built from source (`sandbox/realism/antivm/build-pafish.sh`,
pafish v0.6 pinned by commit) and run only inside the sandbox guests, as ordinary
samples through each route. The Windows check runs pafish plus
`windows-antivm-check.ps1` (39 checks of the kind al-khaser and commodity
malware make: WMI hardware classes, raw SMBIOS and ACPI tables, PnP ids,
services, drivers, the SCSI/ACPI registry keys, MAC, sizes, uptime, user
activity); `windows-antivm-run.sh` drives it through `run_sample.py`. The Linux
check is `linux-desktop/antivm/antivm-check.sh` (25 checks).

| Image | pafish traced (of 58) | Windows/Linux checks traced | 
|---|---|---|
| win11 | 6 -> **2** | 19 -> **8** (of 39) |
| win10 | 4 -> **3** | 18 -> **8** |
| server2025 | 5 -> **2** | 17 -> **8** |
| CAPE win11 | 7 -> **6** | (pafish only: CAPE keeps no start directory; the traced lines come from the NtWriteFile buffers in CAPE's behaviour log, `cape-antivm-run.sh`) |
| Ubuntu desktop | (n/a) | 11 -> **7** (VGA head, as run) / 4 with no PCI display |
| Debian arm64 | (n/a) | 8 -> **4** (QEMU's defaults vs the persona, `linux-arm/antivm-arm.sh`) |
| Android 14 | (n/a) | not measured: the emulator image's identity is not changed (see below) |

Debian arm64, still traced with the persona: the arm64 `virt` board's Red Hat PCIe host
bridge and root ports (1b36), the QEMU PCI subsystem ids, the virtio_blk/virtio_mmio
modules (the arm64 firmware has no AHCI driver) and uptime; hidden: systemd-detect-virt,
DMI/dmidecode strings and the ACPI `BOCHS` OEM id.

"Before" is each image's domain as it was on 2026-12-06 (persona identity of
#4272/#4355, the interaction module of #4338); "after" is the domain rendered by
the current `render-domain.py`/`render-linux-domain.py` and the current
interaction module. Evidence: `evidence/images-4182-*/antivm/`.

### Fixed (2026-12-06)

- **ACPI OEM ID / table ID** of the firmware vendor (QEMU's `x-oem-id`,
  space-padded like real tables): SystemBiosVersion no longer says `BOCHS - 1`
  (pafish's Bochs check), the `HARDWARE\ACPI\DSDT|FADT|RSDT\BOCHS_` keys and the
  Linux ACPI headers are the vendor's.
- **SMBIOS type 4 and 17** without RHEL QEMU's "Red Hat" manufacturer and "CPU 0"
  socket (WMI Win32_PhysicalMemory/Win32_Processor, raw SMBIOS, virt-what's
  `redhat`); **type 0 as a binary table** without the "virtual machine" BIOS
  characteristic (systemd-detect-virt's `vm-other`); chassis version set.
- **vCPU topology**: one socket with N cores. Windows client editions use at most
  two sockets, so the 4- and 8-vCPU guests showed **2 CPUs**; now 4 and 8.
- **No optical drive** on the Windows sandbox images: QEMU's ATAPI INQUIRY data
  says `QEMU DVD-ROM` whatever the IDENTIFY model (WMI, the SCSI registry key).
- **Dialogs and clicks**: the interaction module gets a 200 ms watcher that finds
  a new dialog's affirmative button, moves the cursor there in small steps and
  clicks with real input (pafish's two reverse-Turing dialog checks, 3 s each, and
  their cursor-in-window plausibility check), plus idle clicks and double clicks
  on harmless spots every second or two (pafish's click/double-click checks):
  the desktop, or a spot on the foreground window's title bar that the window
  itself reports as empty caption (`WM_NCHITTEST` = `HTCAPTION`), never a tab
  or a button (a fixed spot closed Edge's only tab, #4793).
- **Linux desktop**: 8 GiB RAM and 4 vCPUs in runs; VMware VMCI/vsock modules
  blacklisted (`blacklist-hypervisor.conf`); the disk grows to 120 GB
  (`grow-desktop-disk.sh`, new builds start at 120 GB).
- **CAPE guest**: the CPUID hypervisor bit cleared and the same ACPI/SMBIOS/
  topology fixes (`cape/win11-cape-kvm.xml`). Its remaining click and dialog
  checks belong to CAPE's own human module (the dialog watcher is in the Windows
  sandbox's orchestrator, not in CAPE's analyzer): open.
- **PCIe root ports and the USB controller** (Windows guests, 2026-12-13): Intel
  `ioh3420` root ports (8086:3420) and an NEC uPD720200 xHCI (`nec-xhci`, 1033:0194)
  instead of Red Hat's 1B36:000C/000D, in `windows/setup/render-domain.py`,
  `cape/win11-cape-kvm.xml` and `ghosts/win11-ghosts-kvm.xml`. Windows re-enumerates
  every device behind the ports on the first boot (the NIC comes up as a new adapter),
  so each golden booted once on the new domain and was activated again
  (`activate-sandbox.py`, `cape/packer/activate-golden.py`) before it was installed.
  The previous goldens and their domain XML, NVRAM and TPM state are in `rollback/`
  (`*-pre-ioh3420-*`). The Linux desktop guest keeps the Red Hat devices.

### What cannot be fixed here, and why

- **rdtsc VM-exit timing** (pafish "rdtsc forcing VM exit"): a CPUID instruction
  always exits to the hypervisor under KVM; no KVM setting hides the extra cycles.
- **Uptime** (GetTickCount, `/proc/uptime`): every run cold-boots a fresh copy.
  A memory snapshot of a long-idle guest would fix it, but the host-passthrough CPU
  with `migratable='off'` blocks libvirt memory snapshots (#358).
- **The display adapter**: QEMU's VGA is PCI 1234:1111 with a Red Hat subsystem
  (the Windows "Microsoft Basic Display Adapter", the Linux `bochs` DRM driver).
  This QEMU build has no other PCI display device without virtio; `ramfb` (no PCI
  device at all) works on the Linux desktop but gives 800x600 only, a worse tell,
  and is not used.
- **The q35 chipset's PCI subsystem ids** (1AF4:1100 on the built-in ICH9
  devices): QEMU has no property to change them.
- **UEFI firmware vendor** (`EDK II - 10000` in SystemBiosVersion, the EFI system
  table): only a custom OVMF build would change it.
- **Install age and USB history** on the Windows images: fixed by
  `sandbox/windows/packer/golden-history.py`, which `patch-golden.sh` runs offline (#4182).
  The install date moves back by the machine's age (five to fourteen weeks, from the
  patch's seed) and one USB flash drive that was plugged in weeks ago leaves its USBSTOR
  and USB keys with first-install timestamps. The file-system and event-log dates were
  already simulated; the setupapi device log is not (it would still show the build date).
  The CAPE guest and `server2025-sandbox` get only the history (`HISTORY_ONLY=1`).
- **Ubuntu desktop guest, in one list** (the Linux persona image; measured in
  [linux-desktop.md](linux-desktop.md)): the QEMU VGA adapter and the `bochs` DRM driver;
  the q35 chipset's PCI subsystem ids; the Red Hat PCIe root ports and qemu-xhci; the
  OVMF firmware vendor; uptime of a few minutes (cold boot per run); `rdtsc` VM-exit
  timing; the KVM CPUID leaf on the host-passthrough CPU; and the virtio devices, which
  the guest needs (blocklisting the VMware modules is done, the virtio ones stay). None
  has a QEMU setting or guest change that hides it without breaking the guest or the
  isolation gates.
- **Android emulator identity**: the AOSP emulator image is recognisable by
  design (`ro.hardware=ranchu`, goldfish devices, `sdk_gphone` build
  properties, the emulator's 10.0.2.x user-mode network). Changing the system
  image's properties means modifying Google's verified image; see
  [android.md](android.md).
- **The Debian arm64 guest is emulated** (TCG): it is slower than hardware and
  its "virt" board is QEMU's (device tree and ACPI name it). See
  [linux-arm.md](linux-arm.md).
