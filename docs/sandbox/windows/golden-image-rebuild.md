# Windows sandbox golden images: build, activation and renewal (#3018, #4182)

The Windows sandbox route (`windows-sandbox`) runs one of these guest images
per run (run option `guest_image`). Each is a Microsoft evaluation edition,
built offline with Packer, activated online on its domain's exact virtual
hardware through a narrow allow-list proxy, and replaced before it expires.

| Image | Edition and build | Golden (homeserver) | Evaluation expires | **Rebuild by** |
|---|---|---|---|---|
| `win11` | Windows 11 Enterprise Evaluation 26H2, 26300.9457 (ISO sha256 `bc3f2408...c10e38`) + Office Home & Business 2019 (retail, licensed) | `/var/dockge/sandbox/golden-images/win11-sandbox.qcow2` | **2027-03-01 22:00 UTC** | **2027-02-15** |
| `server2025` | Windows Server 2025 Datacenter Evaluation (Desktop Experience), 26100.3223 (ISO sha256 `7b052573...bd51`), no Office (a retail Office licence does not cover a server OS) | `/var/dockge/sandbox/golden-images/server2025-sandbox.qcow2` | **2027-05-30 22:28 UTC** | **2027-05-16** |
| `win10` | not built: no Windows 10 evaluation exists any more, and no Microsoft-published hash was found for the business-editions ISO on hand (see "Media") | - | - | - |

Cadence: Windows 11 Enterprise evaluation 90 days, Server 2025 evaluation 180
days. Start the rebuild in the two weeks before the date above; the readiness
probe takes an image out of the guest picker once its `.eval` date has passed
(`scripts/analyzer-readiness-probe.py`, `guest_images`). After a rebuild,
update this table and the `.eval` sidecar.

## Media and licensing

- **Windows ISOs** come from Microsoft's Evaluation Center
  (<https://www.microsoft.com/en-us/evalcenter/>), downloaded over TLS on the
  homeserver into `/var/dockge/sandbox/isos/` (root 0444) with the response
  headers and a `.sha256`. Microsoft publishes no hash for evaluation ISOs; the
  provenance is the Microsoft download host, the size (= Content-Length) and
  Last-Modified, recorded with the build evidence.
- **Xore's own ISOs** (`homeserver:~/thingstouse`, Windows 10/11/Server
  business editions) are not used: Microsoft publishes their SHA-256 only in
  the Visual Studio subscription portal, which needs a sign-in. To use them
  (and the `win10`/`win11` product keys with a Pro/Enterprise edition), record
  the portal's SHA-256 for the exact file next to the ISO; the hashes of the
  files on hand are in the build evidence.
- **Office Home & Business 2019**: `HomeBusiness2019Retail.img`, compared
  byte for byte with a fresh download from `officecdn.microsoft.com` (sha256
  `37ce94bc...1a764`, identical). Installed with the Office Deployment Tool and
  Xore's `office2019` key; activated online (`ospp.vbs /act`) in the
  activation step. `O365ProPlusRetail.img` is not used.
- **Keys** live only in `/etc/apiary/windows-licenses` (root 0600, copied from
  the admin workstation's 0600 file) and, during a build, in
  `$BUILD_ROOT/keys-<os>/office2019.txt` (root 0600, deleted after the build;
  the guest copy is deleted by `05-offline-software.ps1` right after Office
  setup). They are never printed; build logs are checked for key-shaped strings.
- No activation-circumvention tool is used or present in any image.

## What is where (homeserver)

| Path | What |
|---|---|
| `/var/lib/apiary-winsbx-build/` (root 0700) | build area: `repo/` (copy of `sandbox/windows/packer`, `sandbox/cape/packer`, `sandbox/realism`), `offline/` (verified cache + `provenance.tsv`), `cdroot/` (build CD), `pxe/`, `pxe-server2025/`, `persona*/`, logs, candidates |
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

## Patching (no rebuild)

`patch-golden.sh <golden> <out>` writes the current in-guest orchestrator and
the default app associations into a copy of an activated image, offline. Keep
the previous golden under `rollback/`, install the new one on the read-only
mount (`unshare -m` + `mount -o remount,bind,rw` in that namespace only), and
update `.sha256`.

## Install

```bash
sudo unshare -m --propagation private sh -c 'mount -o remount,bind,rw /var/dockge/sandbox/golden-images &&
  install -m 0444 <activated> /var/dockge/sandbox/golden-images/<os>-sandbox.qcow2 && ...'   # + .sha256, .eval, chcon virt_content_t
```

Never write to a golden afterwards; runs use CoW overlays in `/var/dockge/sandbox/vms/`.

## Current images (2026-12-01)

- win11: candidate `win11-sandbox-20261201T213915Z`, persona seed 4182
  (DESKTOP-HJDP6TC, s.iverson), activated sha256 `a215a8f1...`; patched golden
  sha256 `6e4a1f42...` (rollback of the unpatched one in `rollback/`).
- server2025: candidate `server2025-sandbox-20261201T213753Z`, persona seed
  4183, activated sha256 `09e46d0e...`; patched golden sha256 `09605480...`.
