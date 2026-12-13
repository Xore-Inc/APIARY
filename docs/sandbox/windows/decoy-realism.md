# Windows sandbox decoy realism (#4182)

A sample that checks whether it runs in a sandbox should find an ordinary
office PC that someone has used for weeks. Everything here is generated from a
script in the repository, reproducibly, and contains no real personal data: the
names come from common given/family name lists, organisations and domains are
invented (`.example`), there are no credentials, and cookie or form values are
random filler.

## Where it comes from

| Layer | What | Where |
|---|---|---|
| Persona | user, organisation, hostname, time zone, install age, apps, printers, mapped drives, Wi-Fi SSIDs, MRU lists, hardware identity | `sandbox/realism/generate_persona.py --seed N --os win11` (deterministic per seed and OS) |
| Guest content | documents (real .docx/.xlsx/.pdf), desktop clutter, downloads with Mark of the Web history in the browser, Chrome/Edge `History`/`Bookmarks`/`Preferences`, Firefox `places.sqlite`/`cookies.sqlite`/`formhistory.sqlite`, recent-file shortcuts, Office and Explorer MRU, RunMRU, mapped drives, a printer, Wi-Fi profiles, wallpaper, registered owner | `sandbox/windows/packer/scripts/20-decoy-realism.ps1` (Packer, as the persona user) |
| Lived-in history | the guest clock is stepped back over the install age; on each simulated workday applications start and stop and ordinary Application/System events are written, so event logs, prefetch and "last used" times carry weeks of history; the real time is restored afterwards | same script, `history` step |
| Applications | Office Home & Business 2019, LibreOffice, 7-Zip, Adobe Acrobat Reader, Chrome, Firefox ESR, Edge (in-box), VC++ and .NET runtimes | `05-offline-software.ps1` from the verified offline cache |
| Build traces | Setup's cached answer files (they carry the build password), build marker files, Packer leftovers, WinRM listener and firewall rule, UAC back to the Windows default, the firewall back on, permanent autologon for the persona | `21-vm-artifact-cleanup.ps1` and the Packer `shutdown_command` |
| Hardware identity | SMBIOS system/BIOS/baseboard/chassis (Dell model, serials, BIOS date), disk model and serial (SATA IDENTIFY model via a qemu `-global`), RAM >= 8 GiB and >= 4 vCPU from the persona, 1920x1080, e1000e NIC with the Dell-OUI MAC of the bridge's DHCP reservation, KVM signature hidden, CPUID hypervisor bit cleared, VMware backdoor port off, no balloon/guest-agent/virtio devices, a SATA CD drive with a real model string, COM1 as a plain 16550 UART (the one-way live telemetry line, #4370; common PC hardware, no virtio) | `sandbox/windows/setup/render-domain.py` (libvirt domain) |
| Run-time behaviour | the sample starts from Downloads (with Mark of the Web) by default, via Explorer like a double-click; the interaction module moves the mouse in small human-like steps and clicks affirmative buttons in dialogs | `11-detonation-orchestrator.ps1` (job v2) |
| Run evidence names | the at-logon task has an ordinary updater name; no `C:\Samples`, no `sample.exe` (hide source uses `Setup.<ext>`), no FakeNet in the guest | same |

## Regenerating

Use a new seed per golden-image version so a fixed profile cannot be
fingerprinted across rebuilds: `build-sandbox.sh <iso sha256> <seed>`. The seed
and the persona's hostname/user are recorded in the build evidence. The domain
is re-rendered from the same persona (`render-domain.py --persona
<build>/persona/persona.json --name win11-sandbox`), because activation is
bound to that hardware identity.

## What cannot be faked (known limits)

The current list, with the fixes of 2026-12-06 (ACPI OEM ids, SMBIOS type 0/4/17, one
CPU socket, no optical drive, the dialog watcher and idle clicks), is in
[../guest-images.md](../guest-images.md). In short:

- **Uptime.** Every run cold-boots a fresh overlay, so `GetTickCount64` reports
  a few minutes. A memory snapshot taken after a long idle period would fix
  it, but the host-passthrough CPU with `migratable='off'` blocks libvirt
  memory snapshots (#358).
- **rdtsc VM-exit timing**: no KVM setting hides the cost of a forced exit.
- **The display adapter and the chipset's PCI subsystem ids** (1234:1111, 1AF4:1100)
  are QEMU's. The PCIe root ports and the USB controller are Intel `ioh3420` and an
  NEC xHCI since the 2026-12-13 golden re-bake, not Red Hat's 1B36 devices.
- **The UEFI firmware vendor** (`EDK II` in SystemBiosVersion).
- **Install date and USB history**: set by `patch-golden.sh` through
  `golden-history.py` (InstallDate/InstallTime moved back by the machine's age, one USB
  flash drive in USBSTOR/USB). The setupapi device log still shows the build date.
- **Event-log record times** for the simulated history are real records
  written while the clock was set back; the event-log file's own creation
  time is the build date.
- **Browser cache** holds only what the build's first-run created; history,
  cookies and bookmarks are generated, cached page bodies are not.

## Anti-VM test (before/after)

pafish, built from its official source at a pinned commit
(`sandbox/realism/antivm/build-pafish.sh`), runs as an ordinary sample through
the Windows route, never on a host. `parse_pafish.py` turns its `pafish.log`
(collected from the start directory into the run's Logs) into a list of
checks and a traced count, and compares two runs:

1. **before**: the same golden image booted with `render-domain.py --plain`
   (QEMU's default identity: no SMBIOS, QEMU disk/CD model strings, KVM
   signature and hypervisor bit visible);
2. **after**: the real `win11-sandbox` domain.

The results of the current image are in the evidence of the build that made
it and summarised in docs/sandbox/windows/golden-image-rebuild.md. Since #4182's
second round the check is `sandbox/realism/antivm/windows-antivm-run.sh`: pafish
plus `windows-antivm-check.ps1` (39 al-khaser-style checks) in one run through the
route, per image; the before/after table is in [../guest-images.md](../guest-images.md).
