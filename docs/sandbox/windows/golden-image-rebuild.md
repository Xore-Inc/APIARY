# Windows sandbox golden images: build, activation and renewal (#3018, #4182)

The Windows sandbox route (`windows-sandbox`) runs one of these guest images
per run (run option `guest_image`). Built offline with Packer, activated online
on its domain's exact virtual hardware through a narrow allow-list proxy.
Since 2026-12-04 (Xore's decision) the Windows 10 and Windows 11 images are
**activated, non-evaluation editions installed with Xore's keys**; only the
Server 2025 image is still an evaluation (Xore has no key for it).

| Image | Edition and build | Golden (homeserver) | Licence | **Rebuild by** |
|---|---|---|---|---|
| `win11` | Windows 11 Pro, 26H2 26300.9457 (Microsoft multi-edition ISO `Windows11_Client_x64_en-us_26300_9457.iso`, sha256 `bd4307df...ea650`, equal to the hash Microsoft publishes) + Office Home & Business 2019 (retail, licensed) | `/var/dockge/sandbox/golden-images/win11-sandbox.qcow2` | permanent (OEM_DM channel, `slmgr /dli`: Licensed) | no expiry |
| `win10` | Windows 10 Pro, 22H2 19045 (`Win10_22H2_English_x64v1.iso`, sha256 `a6f470ca...2852e`, equal to the published hash) + Office Home & Business 2019 installed, **not activated** (a retail Office key covers one PC, see below) | `/var/dockge/sandbox/golden-images/win10-sandbox.qcow2` | permanent (OEM_DM channel: Licensed) | no expiry |
| `server2025` | Windows Server 2025 Datacenter Evaluation (Desktop Experience), 26100.3223 (ISO sha256 `7b052573...bd51`), no Office (a retail Office licence does not cover a server OS) | `/var/dockge/sandbox/golden-images/server2025-sandbox.qcow2` | evaluation, expires **2027-05-30 22:28 UTC** | **2027-05-16** |

The evaluation reminders (90 days, `.eval` sidecar, readiness probe removing an
expired image from the picker) now apply to `server2025` only: a licensed image
has no `.eval` file, and the probe treats a missing sidecar as "no expiry". The
evaluation watermark of the old win11 image is gone with the evaluation edition.

## Media and licensing

- **Windows 10/11 ISOs** are Microsoft's own multi-edition ISOs from the
  software-download pages (<https://www.microsoft.com/en-us/software-download/windows11>,
  <https://www.microsoft.com/en-us/software-download/windows10ISO>), fetched
  through the link the page itself issues (`software.download.prss.microsoft.com`,
  24 h link) into `/var/dockge/sandbox/isos/` (root 0444). The page publishes a
  SHA-256 per language; the downloaded file's hash is compared with it and both,
  with the source URL, are recorded in `isos/provenance-4182.txt`
  (build evidence). No other download source is used. The ISOs hold Home, Education
  and Pro editions (no Enterprise, no `ei.cfg`): Setup installs the edition the
  key belongs to, so no edition name is given to it.
- **Xore's ISOs** (`homeserver:~/thingstouse`) are used only if byte-identical to a
  hash-verified download; none was needed.
- **Keys**: the `win11`, `win10` and `office2019` lines of
  `/etc/apiary/windows-licenses` (root 0600, copied from the admin
  workstation's 0600 file), checked by shape only. `build-sandbox.sh` hands the
  Windows key to Packer through the environment (`PKR_VAR_product_key`, a
  sensitive variable); Packer renders it into the answer file on the build CD
  (a file in the root-only build area). Setup leaves the key in the guest in
  `Panther\unattend-original.xml` (Windows 11) and in `Panther\setupact.log`:
  `21-vm-artifact-cleanup.ps1` deletes the first and blanks key-shaped strings in
  Setup's logs, and the installed images were scanned (`Panther`, `Logs`, `Setup`,
  `INF`, `Users`, `Sysprep`, event logs, registry hives) for key-shaped strings. The Office key reaches the guest through a
  root-only upload folder deleted after the build. Keys are never printed or
  logged; build logs and evidence are scanned for key-shaped strings.
- **Activation** is online and legitimate only (`slmgr /ato`) through
  `activation-proxy.py` (Microsoft licensing hosts only, every request logged),
  on the domain's own hardware identity (same SMBIOS/UUID/MAC/disk serial and TPM
  as every run's clone), so each run's CoW overlay keeps the activation: nothing
  is re-armed. `slmgr /dli` (without the partial key line) is kept as evidence.
  No activation-circumvention tool (MAS, HWID/KMS38, ohook, ...) is used or present.
- **Office Home & Business 2019**: `HomeBusiness2019Retail.img`, compared byte
  for byte with a fresh download from `officecdn.microsoft.com` (sha256
  `37ce94bc...1a764`, identical). Installed with the Office Deployment Tool and
  Xore's `office2019` key. A retail key covers one PC: it activated on the win11
  image's hardware and Microsoft refused it on win10's (a second PC), so the win10
  image carries Office unlicensed (`activate-sandbox.py --office-best-effort`
  records it; it is not worked around). `O365ProPlusRetail.img` is not used.
- **Licence count**: every detonation runs one CoW clone of one image; at most
  one Windows sandbox guest runs at a time on the host (the guest's MAC pin and
  the shared KVM detonation lock), so one concurrent clone per image and one
  across all three. Whether a single retail/OEM key may back that is for Xore to
  judge; the clone count is unchanged.

## What is where (homeserver)

| Path | What |
|---|---|
| `/var/lib/apiary-winsbx-build/` (root 0700) | build area: `repo/` (copy of `sandbox/windows/packer`, `sandbox/cape/packer`, `sandbox/realism`), `offline/` (verified cache + `provenance.tsv`), `cdroot/` (build CD), `pxe-win11/`, `pxe-win10/`, `pxe-server2025/`, `persona*/`, logs, candidates |
| `/etc/apiary/winsbx-guest-password` | the sandbox-only guest password (24 letters/digits, root 0600); operator copy `~/.config/apiary/winsbx-guest-password` (0600) |
| `/var/dockge/sandbox/golden-images/<os>-sandbox.qcow2` | golden, root 0444, `virt_content_t`, read-only bind mount; `.sha256`, `.eval` |
| `/var/dockge/sandbox/rollback/` | previous goldens with `.sha256` |

## Build

```bash
# 1. offline cache (only place anything is downloaded; hashes, OpenPGP, Authenticode in the guest)
sudo /var/lib/apiary-winsbx-build/fetch-offline-cache.sh
# 2. PXE chain for the ISO (as for CAPE)
cd /var/lib/apiary-winsbx-build/pxe && sudo ./prepare-pxe.sh --no-secureboot <iso>
# 3. build (persona seed: new per golden version)
sudo GUEST_OS=win11 systemd-run --unit=apiary-winsbx-build -E HOME=/root -E PATH=/usr/local/bin:/usr/bin:/usr/sbin \
  --working-directory=/var/lib/apiary-winsbx-build/repo/sandbox/windows/packer \
  /bin/bash /var/lib/apiary-winsbx-build/repo/sandbox/windows/packer/build-sandbox.sh <iso sha256> <seed> 2
```

The build VM has QEMU user networking with `restrict=on` only; Packer reaches
WinRM on 127.0.0.1. Provisioners: `01-hardening.ps1` (Defender, updates,
telemetry, as for CAPE), `05-offline-software.ps1` (runtimes, Sysinternals
with Sysmon, Office, LibreOffice, 7-Zip, Acrobat Reader, Chrome, Firefox ESR,
Inbox/Logs shares), the interception CA, `20-decoy-realism.ps1`,
`11-detonation-orchestrator.ps1`, `21-vm-artifact-cleanup.ps1`; the shutdown
command disables WinRM and turns the firewall back on. Then
`harden-defender-offline.sh <candidate>`.

## Domain and activation

```bash
sudo python3 -I render-domain.py --persona <build>/persona-<os>/persona.json --name <os>-sandbox > dom.xml && sudo virsh define dom.xml
sudo python3 -I activate-sandbox.py --domain <os>-sandbox --image <candidate> --out <activated> --log-dir <dir> [--office]
```

`activate-sandbox.py` boots the candidate from a throwaway overlay with the
domain's own QEMU command line (only guest-invisible backends replaced), runs
the activation as an offline-staged job of the in-guest orchestrator (no agent,
no WinRM), with WinHTTP set to the allow-list proxy (`activation-proxy.py`:
Microsoft licensing hosts only, every request logged), removes the job and its
logs from the overlay, converts it, and hands the TPM/NVRAM state it used to
the domain. It prints `eval_expires_utc=`.

### Changing the virtual hardware

A device change in the domain (2026-12-13: Intel `ioh3420` root ports and an NEC xHCI
instead of Red Hat's 1B36 devices) makes Windows re-enumerate everything behind the
changed devices on its next boot; the NIC comes up as a new adapter. Every golden is
therefore booted once on the new domain and activated again before it is installed:

1. Under the KVM detonation lock, keep the domain XML, the NVRAM and the TPM state in
   `rollback/` (`<os>-sandbox-{domain,VARS,swtpm}-pre-<change>-<ts>`).
2. `virsh define` the changed domain.
3. Run `activate-sandbox.py --domain <os>-sandbox` with the current golden as
   `--image`. The script makes its scratch directory beside `--image`, and the golden
   mount is read-only, so pass a thin qcow2 overlay on the golden from a writable
   directory instead (the output is flattened).
4. Copy the current golden to `rollback/`, then install the output as under "Install".

If activation fails, nothing is written; put the saved XML, NVRAM and TPM state back.
The CAPE guest does the same with `cape/packer/activate-golden.py` and installs like
`cape/install-host.sh --golden-only`. Its `.eval` keeps the earlier expiry, because
re-activating does not restart the evaluation period.

## Patching (no rebuild)

`patch-golden.sh <golden> <out>` writes the current in-guest orchestrator, the
default app associations and the Edge policies (`edge-policies.reg`) into a
copy of an activated image, offline. It also sets the install date and one USB drive in
the plug-in history (`golden-history.py`, #4182), once: an image that already has a
USBSTOR entry keeps its date. `HISTORY_SEED=<text>` gives another drive and age. `HISTORY_ONLY=1` writes only that history (the CAPE guest, and
`server2025-sandbox`, whose orchestrator and Edge set-up were not patched this way). The persona's profile exists already, so
one thing cannot be done offline: Windows' first "Select an app to open this
'http' link" prompt (see "Default browser" below). `prime-default-browser.py`
answers it and writes the image that is installed:

```bash
sudo bash patch-golden.sh <golden> patched.qcow2
sudo python3 -I prime-default-browser.py --domain win11-sandbox --image patched.qcow2 --out primed.qcow2 --log-dir DIR
sudo python3 -I prime-default-browser.py --documents --domain win11-sandbox --image primed.qcow2 --out documents.qcow2 --log-dir DIR
```

The second run primes the document apps (see "Document apps" below); install
its output.

Keep the previous golden under `rollback/`, install the primed image on the
read-only mount (`unshare -m` + `mount -o remount,bind,rw` in that namespace
only), and update `.sha256`. Run both steps under the host's KVM detonation lock
(`flock /run/lock/honeypot-kvm-detonation.lock`) so no run starts meanwhile. A
fresh build gets the same two things from `05-offline-software.ps1` (the Edge
policies) and a `prime-default-browser.py` run after the activation step.

### Default browser (#4296)

The image installs Chrome and Firefox next to Edge. Windows 11 marks a newly
registered browser "New" and shows its chooser (Edge pre-selected, "Always" /
"Just once") the first time any link opens for the user, instead of opening the
default. It stayed on screen for the rest of every run because nothing answered
it. The AppDefaults log (`Microsoft-Windows-Shell-Core/AppDefaults`) shows the
shell rewriting the per-user choice on every launch until a person presses
"Always": `User choice has been reset to prog id MSEdgeHTM for http.
CurrentDefaultProgId: .`

What does **not** fix it, tested in the guest: a `DefaultAssociationsConfiguration`
policy or `DISM /Import-DefaultAppAssociations` (they apply to a profile that
does not exist yet; the persona's exists), removing the policy, deleting the
per-user `UserChoice` keys offline (the shell recreates them and prompts again),
a CPU/SMBIOS identity change. The `UserChoice` keys are protected by UCPD and
cannot be written or deleted from inside the guest.

What fixes it is what a person does. `prime-default-browser.py` boots the
image from a throwaway overlay with the domain's own hardware identity and no
network, lets an offline-staged job open an http link at logon, watches the
screen over QMP, and presses "Always" on the chooser. The same job then opens an
http and an https link again; the image is only written when the chooser stayed
away and Edge started both times. The job and its logs are removed; the
domain's TPM and NVRAM are not touched.

### Document apps (#4622)

A document run stopped at the same kind of prompt: "Select an app to open this
.docx file", with Word and LibreOffice Writer both marked "New", and no
"Always" pressed. The same happened for .xlsx and .rtf, and for .pdf with Acrobat
next to Edge. Behind the chooser, Word, Excel and Acrobat each had their first
start ahead of them ("The Start screen closed unexpectedly", "Microsoft
respects your privacy", "Getting better together", "Powering your
experiences"). The per-user choice for these types is not something the image
build can write, for the reasons given under "Default browser".

`prime-default-browser.py --documents` does it once, the way a person does. It
boots the browser-primed image like the browser step and stages benign
one-line documents (.docx, .xlsx, .pdf, .rtf; the guest's LibreOffice makes the
.doc and .xls from them). The in-guest job `prime-documents.ps1` runs as the
persona. It opens each type as a run does (copied to Downloads with the Mark
of the Web) and uses UI Automation to find the controls, then real pointer
input to press them. On the Windows 11 chooser the controls are only visible
through its WinUI child window, so the job looks there as well. It picks Word,
Excel or Acrobat, and presses
"Always" (or ticks "Always use this app" and presses OK on the older chooser).
It answers each first-start notice with "No, don't send optional data",
Accept, Done, Next or Yes, and never with "Sign in" or "Enable Editing". The
document stays in Protected View. During a run, the guest orchestrator's
dialog clicker presses "Enable Editing" for documents.

Word and Excel are picked only where Office is activated (`OSPP.VBS
/dstatus` reports `---LICENSED---`). Where it is not (the win10 image carries
Office unlicensed, see the Office note above) or not installed (server2025),
LibreOffice Writer and Calc are picked: an unlicensed Word or Excel opens the
Activation Wizard on every start, offline, so a run would stop there instead.
LibreOffice's own first-start questions are turned off in its profile: the
"Default file formats not registered" prompt and Document Recovery after an
unclean exit.

Windows 10 has no WebView2 Runtime (Windows 11 and Server 2025 ship it), and
Acrobat Reader stops every PDF at "needs WebView2 to run" without it (#4644).
For win10, pass Microsoft's Evergreen Standalone installer (x64, from
`https://go.microsoft.com/fwlink/?linkid=2124701`) with its sha256:
`--webview2 MicrosoftEdgeWebView2RuntimeInstallerX64.exe --webview2-sha256 HEX`.
Download it on the homeserver and record the hash there. The host refuses a
file that does not match the hash. The guest installs it per machine, offline,
before Acrobat's first start, and only when `Get-AuthenticodeSignature` reports
it Valid and signed by Microsoft Corporation. The image is written only when
the runtime then reports a version (the `WEBVIEW2 ...` line of the log).

Then it opens every type again. The image is written only when each type
opened in its app with no chooser and no other window. Before the image is
written, the probe files and their recent-file entries (Explorer, Office MRU,
Acrobat, LibreOffice) are removed. The UserChoice ProgIds are in `prime-guest.txt`
(`CHOICE` lines).

### Evaluation watermark (#4296)

The desktop shows "Windows 11 Enterprise Evaluation, Windows License valid for
N days". It cannot be hidden by any supported setting: `PaintDesktopVersion`
only controls the build line, the licence status here is `EnterpriseEval`
(`TIMEBASED_EVAL`, activated on the domain's hardware), and `DISM /online
/Get-TargetEditions` lists no edition it can be converted to. Removing it needs
non-evaluation media (the Visual Studio subscription ISO and Xore's key, whose
SHA-256 is in the "Xore to provide" list of #4182), not a tweak. No tool that
patches or masks the watermark is used.

### Edge policies (#4320)

URL runs start Edge with a disposable `--user-data-dir`, so every run is a fresh
profile. `edge-policies.reg` (merged by `patch-golden.sh`, mirrored in
`05-offline-software.ps1`; `tests/docs/test_4320_edge_policies.py` keeps the two
lists identical) sets: no first-run page, no sign-in or sync offer, no startup
boost or background mode, no "where to save" prompt, downloads to the user's
Downloads folder, download restrictions and SmartScreen (incl. for downloads)
off, as for the rest of the sandbox. The browser then saves the file itself;
the launcher's PowerShell fetch stays as a fallback and records in the run log
when it was used.

`CommandLineFlagSecurityWarningsEnabled=0` (#4862) hides Edge's "You're using an
unsupported command-line flag" infobar, which the launcher's `--log-net-log`
(the run's browser net log) would otherwise show on the page and in every
screenshot. The guest orchestrator also sets it at the start of each run, so
images patched before #4862 get it too.

## Install

```bash
sudo unshare -m --propagation private sh -c 'mount -o remount,bind,rw /var/dockge/sandbox/golden-images &&
  install -m 0444 <activated> /var/dockge/sandbox/golden-images/<os>-sandbox.qcow2 && ...'   # + .sha256, .eval, chcon virt_content_t
```

Never write to a golden afterwards; runs use CoW overlays in `/var/dockge/sandbox/vms/`.

## Renewal cadence

Per image, with the evaluation expiry dates and the anti-VM state:
[../guest-images.md](../guest-images.md#rebuild-and-renewal-cadence). After a
rebuild, re-render the domain (`render-domain.py --persona ... --type0-file
/usr/local/share/apiary-sandbox/smbios/<name>-type0.bin`), check activation in the
`windows-antivm-run.sh` report (`info licence`), and rerun the anti-VM check.

## Current images (2026-12-13)

All on Intel `ioh3420` root ports and an NEC xHCI ("Changing the virtual hardware"),
each booted once on that hardware and activated again; the image before each step is in
`rollback/`.

- win11: build `win11-sandbox-20261201T213915Z`, persona seed 4182 (DESKTOP-HJDP6TC,
  s.iverson); primed `8948f4ee...` (2026-12-04, #4296/#4320); history patch (#4182)
  `a49c0807...`; on the new devices `b5dbef40...` (Windows licensed, Office licensed).
- win10: history patch `c2a7c31f...`; on the new devices `6ae7d892...` (Windows
  licensed; Office not licensed, as before: the retail key belongs to the win11 image).
- server2025: candidate `server2025-sandbox-20261201T213753Z`, persona seed 4183;
  history patch `895c0724...`; on the new devices `198ea207...` (evaluation, expires
  2027-05-30).
- win11-cape (see `../cape/golden-image-rebuild.md`): history patch `e2bef2a9...`; on the
  new devices `7959c82c...` (evaluation, expires 2027-02-27).
