# CAPE golden image: rebuild and evaluation renewal (#4049)

`win11-cape.qcow2` runs the **Windows 11 Enterprise evaluation**. An
evaluation is valid for 90 days from activation; after that Windows turns the
desktop black, reports "not genuine" and shuts down every hour. The image is
therefore rebuilt from a fresh evaluation ISO before it expires. This page is
the whole procedure; it takes about two hours, most of it unattended.

| | |
|---|---|
| Current image | built 2026-11-30 from `26300.9457.260913-1737.26h2_ge_release_svc_refresh` (Windows 11 Enterprise Evaluation, 26H2, en-US) |
| Evaluation expires | **2027-02-27 23:56 UTC** (activated 2026-11-30; `.eval` says `2027-02-27T23:56Z`: host clock plus the guest's remaining grace minutes right after activation) |
| Rebuild by | **2027-02-13** (two weeks before expiry); the readiness probe warns from 14 days before and takes the cape route out of service once it has passed |
| Previous image (rollback) | `/var/dockge/sandbox/rollback/`, see "Rollback" |

Renewal cadence: every 90 days, start the rebuild in the two weeks before the
date above. Update this table, `docs/sandbox/cape/IMPLEMENTATION_PLAN.md` and
`docs/sandbox/README.md` with the new date; the `.eval` sidecar is written by
step 7.

## What is where

| Path (homeserver) | What |
|---|---|
| `/var/dockge/sandbox/isos/` | evaluation ISOs and their `.sha256` (root, 0444). Never in git. |
| `/etc/apiary/cape-guest-analyst` | the sandbox-only `analyst` guest password, one line, root:root 0600 |
| `/var/lib/apiary-cape-build/` | root-only (0700) build area: `packer/` (copy of `sandbox/cape/packer`), `pxe/`, `offline/`, build logs, finished images |
| `/var/dockge/sandbox/golden-images/win11-cape.qcow2` | the golden image, root 0444, `virt_content_t`, read-only bind mount; `.sha256` and `.eval` next to it |
| `/var/dockge/sandbox/rollback/` | previous golden images, root 0444, with `.sha256` |

The operator's copy of the guest password lives in
`~/.config/apiary/cape-guest-analyst` (0600) on the admin workstation. It is a
throwaway: it only exists inside the sandbox guest, which has no route to
anything. Never print it, paste it into an issue or commit it.

## Safety properties of the build

- **No internet in the build VM.** Both QEMU user-mode networks run with
  `restrict=on`: the guest gets QEMU's own DHCP and TFTP (the PXE chain) and
  nothing else. Packer reaches WinRM through a host forward bound to
  `127.0.0.1`.
- **Everything the guest installs is downloaded and checked on the host**
  (step 3) and uploaded by Packer from `offline/`.
- **Activation is the only outside contact**, and it is narrow. It happens
  after the build (step 6), on the win11-cape domain's exact virtual
  hardware: activation is bound to a hardware ID, and an image activated in
  the Packer VM came up as "Notification, 0xC004F00F" (hardware changed:
  not genuine, hourly shutdowns) under the real domain. One QEMU `guestfwd`
  address (`10.0.5.4:3128`) is piped to `activation-proxy.py` on the host's
  loopback, which lets through only `CONNECT :443` and plain `GET`/`HEAD` on
  port 80 to `*.sls.microsoft.com`, `licensing.mp.microsoft.com`,
  `crl.microsoft.com` and `www.microsoft.com`, refuses everything else with
  403, and logs every request. The guest's WinHTTP proxy is set for the
  activation call only and reset straight after. An evaluation installed
  offline stays unactivated (no grace time, hourly shutdowns), which is why
  this one exception exists. The image is clean at that point: no sample
  has ever been on it.
- **The password is never committed.** `autounattend.xml` holds the
  placeholder `${analyst_password}`; `win11-cape.pkr.hcl` renders it with
  `templatefile()` into the build's own CD (`cd_content`). `winrm_pass` has
  no default and is `sensitive`; `build-with-retry.sh` reads it from the
  root-only file into `PKR_VAR_winrm_pass` (never a command-line argument).

## 1. ISO

The Evaluation Center page for Windows 11 Enterprise
(<https://www.microsoft.com/en-us/evalcenter/download-windows-11-enterprise>)
links each ISO directly; no sign-in or form is needed. Take **"ISO -
Enterprise, 64-bit edition, English (United States)"** (not LTSC). For 26H2
the link was `https://go.microsoft.com/fwlink/?LinkId=2382600&clcid=0x409&culture=en-us&country=us`,
which redirects to `software-static.download.prss.microsoft.com`. Read the
current link off the page:

```bash
curl -sSL -A 'Mozilla/5.0' https://www.microsoft.com/en-us/evalcenter/download-windows-11-enterprise \
  | grep -o 'href="https://go.microsoft.com/fwlink/?LinkId=[^"]*"[^>]*aria-label="[^"]*Enterprise ISO 64-bit (en-US)"'
```

Download on the homeserver, keep the response headers, hash it:

```bash
sudo install -d -o root -g root -m 0755 /var/dockge/sandbox/isos
cd /var/dockge/sandbox/isos
sudo curl -fSL --retry 5 -C - -A 'Mozilla/5.0' -D <name>.headers.txt -o <name>.iso.part '<fwlink>'
sudo mv <name>.iso.part <name>.iso
sudo sh -c 'sha256sum <name>.iso > <name>.iso.sha256'; sudo chmod 0444 <name>.iso <name>.iso.sha256
```

Microsoft publishes no SHA-256 for the evaluation ISOs. Record the hash, the
`Content-Length`, `Last-Modified` and the final CDN URL with the build's
evidence. The 26H2 ISO: `Win11_26H2_Enterprise_Eval_x64_en-US.iso`,
8,225,329,152 bytes, Last-Modified 2026-09-17, SHA-256
`bc3f24086ebadc94489066b5ad78089e2cf5c3491e90e790bb81a2b199c10e38`.

Check the image name `autounattend.xml` must match
(`/IMAGE/NAME`, currently `Windows 11 Enterprise Evaluation`):

```bash
sudo mkdir -p /mnt/w11iso && sudo mount -o loop,ro <name>.iso /mnt/w11iso
sudo python3 -I -c '
import re,struct; f=open("/mnt/w11iso/sources/install.wim","rb"); h=f.read(208)
n=int.from_bytes(h[0x48:0x4f],"little"); f.seek(struct.unpack("<Q",h[0x50:0x58])[0])
print(re.findall("<NAME>(.*?)</NAME>", f.read(n).decode("utf-16-le","replace")))'
sudo umount /mnt/w11iso
```

## 2. Guest password

Generate once per rebuild (24 letters and digits; `build-with-retry.sh`
refuses characters the XML would need escaped):

```bash
umask 077
python3 -I -c 'import secrets,string; a=string.ascii_letters+string.digits; print("".join(secrets.choice(a) for _ in range(24)))' \
  > ~/.config/apiary/cape-guest-analyst
ssh homeserver 'sudo sh -c "umask 077; cat > /etc/apiary/cape-guest-analyst"' < ~/.config/apiary/cape-guest-analyst
```

`/etc/apiary` itself stays 0755 (other services read their files there); only
the password file is 0600.

## 3. Build area, offline cache and tools

```bash
sudo install -d -o root -g root -m 0700 /var/lib/apiary-cape-build /var/lib/apiary-cape-build/offline/wheels
sudo cp -r sandbox/cape/packer sandbox/windows/packer/pxe /var/lib/apiary-cape-build/
```

- **Packer**: from `releases.hashicorp.com`, the zip plus `SHA256SUMS` and
  `SHA256SUMS.sig`, checked against HashiCorp's key (primary fingerprint
  `C874 011F 0AB4 0511 0D02 1055 3436 5D94 72D7 468F`), installed as
  `/usr/local/bin/packer`. 2026-11-30: Packer 1.16.2, qemu plugin 1.1.8
  (`sudo packer init win11-cape.pkr.hcl` in the build area's `packer/`).
- **32-bit Python 3.11.9** (CAPE's guest requirement): `python-3.11.9.exe`
  and `.asc` from python.org into `offline/`; the signature must verify
  against the Windows release signer, Steve Dower
  (`7ED1 0B65 31D7 C8E1 BC29 6021 FC62 4643 4870 34E5`). SHA-256
  `af19e5e2f03e715a822181f2cb7d4efef4eda13fa4a2db6da12e998e46f5cbf9`.
- **Pillow** wheel for cp311-win32 into `offline/wheels/`:
  `python3 -m pip download --no-deps --only-binary=:all: --platform win32 --python-version 3.11 --implementation cp --abi cp311 Pillow -d offline/wheels`;
  compare its SHA-256 with PyPI's (`https://pypi.org/pypi/pillow/<ver>/json`).
  2026-11-30: pillow 13.0.0,
  `6a0920cb55df5a4d3f6862964908078c0bd59332bdd1bcd20d14e8c70ef27cc5`.
- **PXE staging** for this ISO (iPXE from the pinned commit with the boot
  script embedded, wimboot at its pinned hash, BCD/boot.sdi/boot.wim from the
  ISO; unsigned, the CAPE template boots non-secboot OVMF):
  `cd /var/lib/apiary-cape-build/pxe && sudo ./prepare-pxe.sh --no-secureboot /var/dockge/sandbox/isos/<name>.iso`.
  Needs gcc/make/perl/git; without the full `7z` it loop-mounts the ISO.
- `ncat` (nmap-ncat) and `swtpm` for the activation boot; `xorriso` for
  Packer's CD.

## 4. Build

```bash
sudo systemd-run --unit=apiary-cape-build -E HOME=/root \
  --working-directory=/var/lib/apiary-cape-build/packer \
  /bin/bash /var/lib/apiary-cape-build/packer/build-with-retry.sh sha256:<iso sha256> 2
sudo journalctl -fu apiary-cape-build        # or packer-build.log in the build area
```

The wrapper picks `/usr/libexec/qemu-kvm` and the EL OVMF pair, starts the
activation proxy, starts `unplug-pxe-after-delay.sh` against the build's QMP
socket (disables the PXE NIC and ejects the ISO after 120 s so Setup's
restarts boot the disk), and builds. What happens in the guest:
`autounattend.xml` (Enterprise Evaluation, Defender services disabled in
specialize, the `analyst` account, WinRM) → `01-hardening.ps1` (Defender
preferences, Windows Update, telemetry, UAC, firewall, SmartScreen off) →
restart → `02-cape-agent.ps1` (Python and Pillow from the offline cache, the
CAPE agent as the at-logon "CAPE Agent" task, Teredo/LLMNR off, the permanent
Winlogon autologon for `analyst` with no `AutoLogonCount`) → cleanup (DNS back to DHCP, event logs, temp files) →
shutdown. Result: `/var/lib/apiary-cape-build/win11-cape-<ts>.qcow2` and
`.sha256`, both 0400.

## 5. Offline Defender pass

```bash
sudo LIBGUESTFS_BACKEND=direct sandbox/windows/packer/harden-defender-offline.sh /var/lib/apiary-cape-build/win11-cape-<ts>.qcow2
sudo sh -c 'cd /var/lib/apiary-cape-build && sha256sum win11-cape-<ts>.qcow2 > win11-cape-<ts>.qcow2.sha256'
```

It writes the Defender service `Start=4` values and `TamperProtection=4`
into the offline hive (nothing is running to revert them) and reads them
back. The hash changes, so write the `.sha256` again afterwards. The
in-guest probe (step 8) reports what Defender says after a real boot.

## 6. Activate on the domain's hardware

With `win11-cape` shut off:

```bash
sudo python3 -I sandbox/cape/packer/activate-golden.py \
  --image /var/lib/apiary-cape-build/win11-cape-<ts>.qcow2 \
  --out /var/lib/apiary-cape-build/win11-cape-<ts>-activated.qcow2 --log-dir /var/lib/apiary-cape-build/activate-log
```

It takes libvirt's own QEMU command line for `win11-cape`
(`virsh domxml-to-native`), so CPU, memory, SMBIOS identity, UUID, Secure
Boot firmware, disk model and serial, NIC model and MAC are those of the
domain, and swaps only guest-invisible backends: a throwaway overlay on the
candidate, copies of the domain's NVRAM and TPM state (the live ones are not
touched), and for the NIC a `restrict=on` user network whose only openings
are a loopback forward to the CAPE agent and the activation `guestfwd`. It
waits for the agent (so autologon is proven here too), runs `slmgr /ato`
through the proxy (retrying while Windows' own at-logon attempt holds the
licensing service, `0xC004E028`), checks `LicenseStatus=1`, prints
`eval_expires_utc=...` (host clock plus the guest's remaining grace
minutes), shuts the guest down cleanly and flattens the result into `--out`
with a `.sha256`. Check `activate-log/activation-proxy.log`: on 2026-11-30 it
showed two CONNECTs (`activation-v2` and `validation-v2.sls.microsoft.com`)
and nothing denied.

The 90 days count from the first activation of an installation, so do not
activate anywhere else first (the template does not).

## 7. Install as the golden image

With `win11-cape` shut off and the CAPE worker path stopped:

```bash
sudo systemctl stop honeypot-cape-worker.path
sudo sandbox/cape/install-host.sh --golden-only \
  --golden-from /var/lib/apiary-cape-build/win11-cape-<ts>-activated.qcow2 --eval-expires <eval_expires_utc>
```

It stops the read-only mount, copies the image and checks its hash, moves the
previous image to `/var/dockge/sandbox/rollback/win11-cape.<ts>.<sha12>.qcow2`
(+ `.sha256`, `.eval`), writes `win11-cape.qcow2.sha256` and `.eval`, sets
root 0444 and `virt_content_t`, remounts read-only and recreates the overlay.
Nothing else in the CAPE stack is touched.

The install date and USB plug-in history (#4182) are written into a copy of the
activated image offline, before this step:
`sudo HISTORY_ONLY=1 sandbox/windows/packer/patch-golden.sh <golden> <out>` (only the
registry history; the orchestrator and Edge parts of that script are for the
Windows sandbox guests). Install `<out>` as above, with the `--eval-expires` of the
image it was made from.

## 8. Prove isolation from inside the guest, before any sample

```bash
sudo python3 -I sandbox/cape/verify-cape-isolation.py --guest --evidence <dir> \
  --target lan-gw-80,<lan gateway>,80 --target lan-ws-22,<admin workstation>,22 ...
```

Boots the new image behind the virbr-cape gate, waits for the CAPE agent
(this is also the autologon check), and runs the benign probe through the
agent: public IPv4 and IPv6 on 25/53/80/443/6667, the LAN (pass specific
hosts with `--target`; the repository is public), WireGuard, Docker
gateways, Elasticsearch, backend, Arcane, direct DNS; only the result server
and INetSim may answer and every name must resolve to INetSim. It also
prints Defender's state and the licence status (must be `status=1` with
grace minutes left; `status=5` means the activation did not hold). `RESULT: PASS` or no
detonation. The guest is destroyed and the overlay replaced afterwards.

Then let the readiness probe pick it up
(`sudo /usr/local/libexec/analyzer-readiness-probe.py --print | jq .routes.cape,.golden_images`)
and start the worker path again (`sudo systemctl start honeypot-cape-worker.path`).

## Rollback

```bash
sudo sandbox/cape/install-host.sh --golden-only \
  --golden-from /var/dockge/sandbox/rollback/win11-cape.<ts>.<sha12>.qcow2 \
  --eval-expires <that image's expiry, from its .eval>
```

The image being replaced goes to `rollback/` in turn. A rollback to an image
whose evaluation has expired leaves the cape route not ready (the probe says
why).

## Clean up

Remove the finished image from the build area once it is installed (the
golden and rollback copies are the ones kept), and `pxe/ipxe` (the iPXE
source tree). Keep the ISO until the next rebuild.
