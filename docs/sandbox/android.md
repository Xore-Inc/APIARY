# Linux sandbox: the Android 14 guest (#4182)

The Linux sandbox route's third guest runs APKs on Android 14: Google's AOSP
emulator image under the official Android emulator, with KVM, headless. The run
option `guest_image: android14` picks it; the run dialog offers "Android 14" while
the readiness probe reports it ready (golden AVD sealed, emulator and system image
present, `/dev/kvm` usable), and otherwise says why.

## Media

`sandbox/linux-android/fetch-android-sdk.py` takes every package from Google's SDK
repository (dl.google.com): the package list from Google's repository manifests
(`repository2-3.xml`, `sys-img/android/sys-img2-4.xml`) over HTTPS, each archive's
size and SHA-1 checked against its manifest entry, the SHA-256 recorded
(`android14.provenance.json`). Google publishes no detached signature for SDK
packages; the manifest checksum from Google's own host is the integrity anchor,
the same check `sdkmanager` makes. Pinned (a newer revision in the manifest is
reported, never taken silently):

| Package | Revision | Use |
|---|---|---|
| `system-images;android-34;default;x86_64` | 4 | the guest: AOSP Android 14, no Google APIs, `userdebug` |
| `emulator` (stable channel) | 37.3.10 | the emulator (its own QEMU, `-no-window`) |
| `platform-tools` | 37.0.3 | adb |
| `build-tools;35.0.0`, `platforms;android-34` | 35.0.0 / 3 | only to build the benign test APK |

The SDK packages are under the Android Software Development Kit License Agreement.

## Build

    sudo bash sandbox/linux-android/android-guest.sh build [--seed 4194]

1. Fetch and verify (above) into `/var/lib/honeypot-sandbox/android/sdk`.
2. A fresh AVD (`config.ini`: 4 cores, 6 GiB, 1080x2400 at 420 dpi like a Pixel,
   32 GB data partition, no cameras or audio) boots once with **no network at
   all**: the emulator runs in a network namespace that holds only loopback and a
   dummy interface with a ULA address (the emulator resolves `::1` with
   AI_ADDRCONFIG, which needs one), as the unprivileged `apiary-android` user
   (group `kvm`) with no_new_privs.
3. The persona (`realism/generate_persona.py --os android14`, invented: owner,
   device name, 30-60 contacts, SMS threads, a call log of months, calendar events,
   saved Wi-Fi networks by name, screenshots and downloaded PDFs with their dates)
   goes in over adb as root (`userdebug`) through the apps' own content providers
   (`apply-persona.py`: one generated script, every value shell-quoted).
4. Clean shutdown; the AVD's disks (`userdata-qemu.img`, `encryptionkey.img`, ...)
   become the golden image `golden/android14.avd` (root 0444 in a root 0555
   directory, `SHA256SUMS`) with `android14.persona.json` and the provenance.

## How a run uses it

`run-linux-sample.sh` with `guest_image: android14` calls
`linux-android/android-guest.sh run`:

- The golden AVD is copied (reflink) for the run and deleted afterwards.
- The emulator runs inside a network namespace whose only link is a veth port on
  `virbr-hpsbx` with the guest's address 198.18.0.2, gateway and DNS 198.18.0.1
  (the route's INetSim or netgw gateway) and this job's MAC (Google's OUI), IPv6 off
  on that port. The bridge's isolation tables, the capture filtered to that MAC,
  Suricata, the egress summary and the kill switch apply as to the other guests.
  The emulator process runs unprivileged with no_new_privs and the Android guest
  sits behind the emulator's user-mode network, so nothing in the namespace can put
  a raw frame on the bridge (the VM guests' `honeypot-sandbox-strict` nwfilter has
  nothing to filter here: no frame the guest controls reaches the port).
- The APK is installed with its runtime permissions granted (`adb install -g`, a
  user tapping Allow), launched, and driven by `monkey` unless interactivity is
  off. Process lists every 5 s, logcat, screenshots, the package's `dumpsys`, its
  files with hashes, new files on shared storage and the sockets before and after
  are collected into the run's result (`android/`), with the Linux runner's usual
  files (`stdout.txt`, `processes-*.txt`, `sockets-*.txt`, `exit-status.txt`).
- Only APKs are accepted: the backend classifies a ZIP with `AndroidManifest.xml` and
  `classes.dex`/`resources.arsc` as `apk` (platform Android, dynamic), offers the Linux
  sandbox for it, and refuses an APK on the other Linux guests and anything but an
  APK on this one (`linux_guest_payload_refusal`); the runner checks the ZIP magic again. The isolated network mode only until its per-mode proofs pass: `verify-netgw.py` proves the
  Android guest per mode with the benign proof APK as its probe (the run's egress matches the mode,
  the request is a decoded flow in the intercepting modes), and `rebuild-netgw-images.sh` includes
  it once the AVD and `/var/lib/honeypot-sandbox/proof/apiary-test.apk` exist (#4182). The
  backend offers a mode for the guest only after that, and refuses the others.
  URL runs, live video, elevate and analyst control are refused with their reasons
  (the backend refuses the same).

## Isolation proof and detonation proof

- `verify-linux-isolation.sh --guest --guest-image android14`: the bridge gate
  plus `linux-android/isolation-probe-android.sh` run inside Android (adb shell
  as the shell user, toybox `ping`/`nc`) through the same runner path; also a row
  of `rebuild-netgw-images.sh` when the golden AVD is installed.
- Detonation proof: the benign test APK (`sandbox/realism/proof/apk`, built by
  `build-proof-samples.sh` with the JDK and the official build tools, signed with a
  throwaway key): on each launch it makes a new random run token, logs it
  (`APIARY-TEST: started token=...`), writes it to a marker in its data directory
  (`apiary-test-marker.txt`) and makes two HTTP requests with a User-Agent carrying its
  package and the token: one to `cdn-update.example.net`, which only the fake internet
  answers, and one to `connectivitycheck.gstatic.com/generate_204`, the public check the
  guest's own system already makes, so the app's own request also shows over guarded and
  Tor (logcat `APIARY-TEST: connectivity 204`). The run's own results carry the proof: stdout has
  the install, the launch (`monkey`), the logcat lines with the token and a
  "files written by the app" section with the marker's path and first bytes, and
  `files_written` lists the path (`files-created-or-changed.tsv`, built from the
  guest with `stat`).

## Anti-VM state

The AOSP emulator image is recognisable by design and is not modified here:
`ro.hardware=ranchu`, `ro.product.model`/fingerprint of an `sdk_gphone64_x86_64`
build, goldfish/virtio devices, `/dev/qemu_pipe`, the emulator's 10.0.2.x network
with its fixed gateway and DNS, `ro.kernel.qemu`, the emulator's sensors and
battery. Changing the system properties means editing Google's verified system and
vendor images (or running `-writable-system` overlays), which would make the image
no longer the official one; that is left open. What a sample sees of the user is
the persona: contacts, messages, calls, calendar, photos, downloads, Wi-Fi history
and a device name.

## Rebuild cadence

When Google publishes a new revision of the Android 14 system image or a new
stable emulator (the fetch reports both), and at least quarterly, with a new
persona seed; then one isolation proof and one APK detonation before relying on it.
