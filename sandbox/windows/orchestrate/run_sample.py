#!/usr/bin/env python3
"""
run_sample.py — Windows 11 sandbox detonation orchestrator

#490: default mode is in-guest orchestration, no live channel to the guest
while a sample is actually running:
1. Build a fresh CoW clone from the golden image (domain NOT started)
2. virt-copy-in the sample + a job.json into that clone's C:\\Analysis --
   offline, via libguestfs, while nothing has the disk open
3. Start the domain. Its own AtLogOn-triggered scheduled task (installed by
   packer/scripts/11-detonation-orchestrator.ps1) finds job.json and runs
   the entire sequence locally: telemetry start, registry/autoruns
   snapshots, execute sample, observe, snapshot again, telemetry stop,
   EVTX export -- then Stop-Computer's itself.
4. The host has no channel to ask "are you done" -- it polls `virsh
   domstate` (libvirt itself, not a guest-authenticated call) and treats a
   clean self-shutdown within a generous deadline as success. Past the
   deadline with the domain still running, it force-kills it (virsh
   destroy) and flags the result as a watchdog timeout instead of silently
   producing nothing.
5. Either way, once the domain is off: virt-copy-out C:\\Analysis\\Logs back
   to the host -- offline again.
6. Revert (throw away the used clone), same as always.

A sample that achieves SYSTEM during its run finds no listening service, no
credentials, and no share to reach the host with -- there is nothing live to
attack. See #94 (found the original live-WinRM-channel exposure) and #490
(this rearchitect).

Legacy WinRM-driven mode (copy sample over SMB, drive every step over a live
authenticated WinRM channel while the sample runs, pull results back over
SMB) is preserved behind WINDOWS_SANDBOX_LEGACY_WINRM=1 for one release as a
rollback path, not because it's still the intended way to run this. It has
the exposure #490 exists to remove -- use it only to compare a suspicious
result against, or if the in-guest path is broken and needs bypassing.

Artifacts are written to the local results directory only. This orchestrator
performs no outbound network access and never pushes anywhere: the analysis
host has no route off the sandbox bridge, and the dashboard reads results from
the spool. See IMPLEMENTATION_PLAN.md "Host Constraints".

Requires:
  pip install pywinrm paramiko python-evtx   # legacy mode + verify_vm_detection.py only
  libguestfs-tools (virt-copy-in/out, guestfish) -- the default in-guest mode
  libvirt with the golden domain defined (see IMPLEMENTATION_PLAN.md Phase 2)

Env vars:
  WINDOWS_SANDBOX_LEGACY_WINRM  Set to 1 to use the old live-WinRM path
                     instead of the default in-guest orchestration (#490)
  VM_HOST            IP of Windows VM (legacy WinRM mode / debug tooling only)
  VM_USER            Windows username (legacy mode only)
  VM_PASS            Windows password (legacy mode only)
  LIBVIRT_URI        libvirt connection URI (default: qemu:///system)
  VM_DOMAIN          libvirt domain name (default: win11-sandbox)
  VIRSH_PATH         Path to the virsh binary (default: /usr/bin/virsh)
  GUESTFISH_PATH     Path to the guestfish binary (default: /usr/bin/guestfish)
  VIRT_WIN_REG_PATH  Path to virt-win-reg (default: /usr/bin/virt-win-reg)
  VIRT_LS_PATH       Path to virt-ls (default: /usr/bin/virt-ls)
  GOLDEN_IMAGE       Path to the golden qcow2 (default:
                     /var/dockge/sandbox/golden-images/win11-analysis.qcow2)
  VM_DISK            Path to the per-run CoW clone (default:
                     /var/dockge/sandbox/vms/$VM_DOMAIN.qcow2)
  OBSERVATION_SECS   Seconds to observe (default: 1800 -- #297, 15-60min
                     recommended per RESEARCH.md; a short window is
                     defeated by a sample doing nothing more than a long
                     sleep before its real payload)
  WATCHDOG_BUFFER_SECS  Extra seconds beyond OBSERVATION_SECS the host waits
                     for the guest's own self-shutdown before concluding the
                     run is hung and force-killing it (default: 2700 -- #490
                     live-tested: the guest's own unfiltered registry export
                     alone took ~8.5min each for the before/after snapshot,
                     ~17min total, before autoruns/telemetry-stop/EVTX-export
                     overhead on top of that; 45min gives real headroom
                     rather than sitting at the measured floor)
"""

import argparse
import hashlib
import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime
from pathlib import Path

sys.path.insert(
    0, str(Path(__file__).resolve().parent)
)  # winsbx.py sits next to this file, also when imported by path
import winsbx  # noqa: E402

# libguestfs's libvirt backend runs its appliance as qemu and cannot open the
# golden image's backing chain from every directory on EL (#4227); the runner
# is root, so the direct backend is used unless the environment says otherwise.
os.environ.setdefault("LIBGUESTFS_BACKEND", "direct")

try:
    import winrm
except ImportError:
    winrm = None  # WinRM not available — use subprocess fallback

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger(__name__)

VM_HOST = os.environ.get("VM_HOST", "10.10.10.2")
VM_USER = os.environ.get("VM_USER", "analyst")
# Must match winrm_pass's actual default in packer/win11-analysis.pkr.hcl —
# this drifted out of sync with it (was 'malware') until #358's cleanup.
VM_PASS = os.environ.get("VM_PASS", "malware123!")
VIRSH_PATH = os.environ.get("VIRSH_PATH", "/usr/bin/virsh")
GUESTFISH_PATH = os.environ.get("GUESTFISH_PATH", "/usr/bin/guestfish")
VIRT_WIN_REG_PATH = os.environ.get("VIRT_WIN_REG_PATH", "/usr/bin/virt-win-reg")
VIRT_LS_PATH = os.environ.get("VIRT_LS_PATH", "/usr/bin/virt-ls")
VIRT_COPY_IN_PATH = os.environ.get("VIRT_COPY_IN_PATH", "/usr/bin/virt-copy-in")
VIRT_COPY_OUT_PATH = os.environ.get("VIRT_COPY_OUT_PATH", "/usr/bin/virt-copy-out")
LIBVIRT_URI = os.environ.get("LIBVIRT_URI", "qemu:///system")
VM_DOMAIN = os.environ.get("VM_DOMAIN", "win11-sandbox")
GOLDEN_IMAGE = Path(
    os.environ.get("GOLDEN_IMAGE", "/var/dockge/sandbox/golden-images/win11-analysis.qcow2")
)
VM_DISK = Path(os.environ.get("VM_DISK", f"/var/dockge/sandbox/vms/{VM_DOMAIN}.qcow2"))
OBS_SECS = int(os.environ.get("OBSERVATION_SECS", "1800"))  # #297
# #4227: job v2 no longer exports the full registry twice; boot, autoruns
# (2 x 120 s cap), the Sysmon export and shutdown fit in 15 min.
WATCHDOG_BUFFER_SECS = int(os.environ.get("WATCHDOG_BUFFER_SECS", "900"))  # #490
LEGACY_WINRM_MODE = os.environ.get("WINDOWS_SANDBOX_LEGACY_WINRM", "") == "1"
# #296's live memory dump is a full-RAM file per run; opt-in only.
MEMORY_DUMP = os.environ.get("WINDOWS_SANDBOX_MEMORY_DUMP", "") == "1"
WORK_DIR = Path(
    os.environ.get("WINDOWS_SANDBOX_WORK_DIR", "/var/lib/honeypot-windows-sandbox/runs")
)
# Touch this file during a run's observation window to cut it short without
# failing the job -- see observe_with_early_stop(). Fixed path rather than
# per-job: only one detonation runs at a time (single VM, single worker), so
# there is never more than one observation window active to target.
STOP_EARLY_SENTINEL = Path(
    os.environ.get("STOP_EARLY_SENTINEL", "/var/lib/honeypot-windows-sandbox/stop-early")
)
ARTIFACT_DIR = Path(os.environ.get("WINDOWS_SANDBOX_RESULTS_DIR", "reports/windows-sandbox"))
# #956: 'Samples' -> 'Inbox' -- pafish's gensandbox_path() (real source)
# flags any running module's path containing "\SAMPLE" as a sandbox tell,
# and every detonation ran the sample from this exact share. Confirmed
# live: pafish's "Checking file path" read traced! against C:\Samples\
# pafish.exe. 'Inbox' avoids that substring (and "virus"/"malware"/
# "sandbox", the other strings gensandbox_path() checks for).
SAMPLE_SHARE = f"\\\\{VM_HOST}\\Inbox"
LOGS_SHARE = f"\\\\{VM_HOST}\\Logs"

# #510: docker-compose.sandbox.yml's Zeek/Suricata/tcpdump sniff the libvirt
# bridge from the host side -- the only vantage point that sees traffic the
# guest sends to an address nothing answers on. Nothing ever actually
# started or stopped them per detonation; INetSim (also in that compose
# file) is deliberately left out of GATEWAY_SERVICES because in-guest
# FakeNet-NG (started by the orchestrator inside the guest itself) already
# supersedes its job -- see docker-compose.sandbox.yml's own header comment.
# Deliberately NOT derived from __file__: install-worker.sh installs this
# script to /usr/local/libexec/honeypot-sandbox/windows/orchestrate/, a
# directory tree completely unrelated to the repo checkout that actually
# holds docker-compose.sandbox.yml (/var/dockge/stacks/honeypot-stack/ by
# convention -- see scripts/install-homeserver.conf.example's REPO_DIR).
# A path derived from the installed location would never exist, and did
# not on this host -- confirmed live 2026-08-05 relative to the same
# GOLDEN_IMAGE/VM_DISK convention above, absolute and hardcoded rather than
# computed from where this file happens to run from.
GATEWAY_COMPOSE = Path(
    os.environ.get(
        "SANDBOX_GATEWAY_COMPOSE", "/var/dockge/stacks/honeypot-stack/docker-compose.sandbox.yml"
    )
)
GATEWAY_SERVICES = ["zeek", "suricata", "tcpdump"]
# #4227: off by default; the runner captures the bridge itself (winsbx.Capture)
# and the network mode's gateway is netgw.py's.
GATEWAY_ENABLED = os.environ.get("SANDBOX_GATEWAY_ENABLED", "") == "1"


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def virsh(cmd: list, timeout: int = 120) -> str:
    """Execute a virsh command against the configured libvirt URI."""
    result = subprocess.run(
        [VIRSH_PATH, "--connect", LIBVIRT_URI] + cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if result.returncode != 0:
        raise RuntimeError(f"virsh {' '.join(cmd)} failed: {result.stderr.strip()}")
    return result.stdout.strip()


# #4787: libvirt's nwfilter setup can lose an ebtables race when several runs
# start close together ("RULE_DELETE failed"). One more start after a short
# pause absorbs it; a second failure ends the run with libvirt's own error.
VM_START_RETRY_SECS = int(os.environ.get("WINDOWS_SANDBOX_VM_START_RETRY_SECS", "5"))


def start_domain(domain: str) -> None:
    """Start `domain`, retrying once after a transient libvirt failure."""
    try:
        virsh(["start", domain])
        return
    except RuntimeError as first:
        state = subprocess.run(
            [VIRSH_PATH, "--connect", LIBVIRT_URI, "domstate", domain],
            capture_output=True,
            text=True,
            timeout=30,
        )
        if state.returncode == 0 and state.stdout.strip() == "running":
            return
        log.warning(f"{first}; retrying the start once in {VM_START_RETRY_SECS}s")
    time.sleep(VM_START_RETRY_SECS)
    try:
        virsh(["start", domain])
    except RuntimeError as second:
        raise RuntimeError(f"guest {domain} did not start (retried once): {second}") from None


BRIDGE_ISOLATION = os.environ.get(
    "BRIDGE_ISOLATION", "/usr/local/libexec/honeypot-sandbox/bridge-isolation.sh"
)


def require_bridge_isolation():
    """#4048: refuse to boot any guest on virbr-sandbox unless the host
    isolation for that bridge is in place: the raw nft table exactly as
    windows-isolation.nft says, strict rp_filter and no forwarding on the
    bridge, firewalld's DROP zone, no NAT, DNS off on the host. Fail closed:
    a missing script, a timeout or any FAIL line stops the run before qemu
    starts. The bridge sysctls are re-pinned first, because a NAT network or
    Docker turning ip_forward on resets forwarding on every interface."""
    subprocess.run(
        [BRIDGE_ISOLATION, "pin-sysctl", "windows"], capture_output=True, text=True, timeout=60
    )
    try:
        result = subprocess.run(
            [BRIDGE_ISOLATION, "verify", "windows"], capture_output=True, text=True, timeout=120
        )
    except (OSError, subprocess.TimeoutExpired) as error:
        raise RuntimeError(
            f"virbr-sandbox isolation could not be verified ({error}); refusing to boot a guest"
        ) from error
    if result.returncode != 0:
        failed = [line for line in result.stdout.splitlines() if line.startswith("FAIL")]
        raise RuntimeError(
            "virbr-sandbox isolation is not in place; refusing to boot a guest: "
            + "; ".join(failed[:5] or [result.stderr.strip() or "verify failed"])
        )
    log.info("virbr-sandbox isolation verified")


def verify_golden_checksum():
    """Verify GOLDEN_IMAGE against its .sha256 before trusting it for a clone.

    #86: the golden image is the root of trust for every detonation guest --
    an unverified multi-GB file sitting on a shared spindle for months
    between rebuilds is exactly the thing worth hashing. build-with-retry.sh
    writes GOLDEN_IMAGE.sha256 once, right after a successful build.

    A full sha256 of a 25-35 GB file takes real time, and revert_to_golden()
    runs before every single detonation -- possibly several times an hour in
    a busy queue. Re-hashing an unchanged file that often is wasted work, so
    the result is cached against the image's mtime+size in a sentinel file;
    corruption between two reverts with no intervening rebuild is only
    caught on the next real re-verification, the accepted tradeoff for not
    paying the full hash cost on every revert. Same caching scheme as
    kvm_manage.sh's verify_golden_checksum() (shell, for manual/setup use);
    this is the one that actually guards the live detonation path.
    """
    sums = GOLDEN_IMAGE.with_suffix(GOLDEN_IMAGE.suffix + ".sha256")
    if not sums.exists():
        log.warning(
            f"No {sums} found -- skipping integrity check (run build-with-retry.sh to generate one)"
        )
        return
    stat = GOLDEN_IMAGE.stat()
    current = f"{int(stat.st_mtime)}-{stat.st_size}"
    # #4227: the golden image sits on a read-only mount; the stamp lives in the
    # runner's state directory.
    stamp_dir = (
        Path(os.environ.get("WINDOWS_SANDBOX_STATE_DIR", "/var/lib/honeypot-windows-sandbox"))
        / "golden-verified"
    )
    stamp_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    stamp = stamp_dir / (GOLDEN_IMAGE.name + ".sha256.verified")
    if stamp.exists() and stamp.read_text().strip() == current:
        return
    log.info("Verifying golden image checksum (first use since last rebuild)...")
    expected = sums.read_text().split()[0].strip().lower()
    h = hashlib.sha256()
    with GOLDEN_IMAGE.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    actual = h.hexdigest()
    if actual != expected:
        raise RuntimeError(
            f"Golden image checksum mismatch: {GOLDEN_IMAGE} does not match {sums} "
            f"(expected {expected}, got {actual}). Refusing to clone -- every "
            f"detonation guest would inherit a corrupted or tampered image."
        )
    stamp.write_text(current)
    log.info("Golden image checksum verified.")


def revert_to_golden(start: bool = True):
    """Reset the domain to a fresh clone of the golden image, and boot it
    unless `start` is False.

    virsh snapshot-revert (memory-state or disk-only) is not usable here: the
    domain's host-passthrough migratable='off' CPU config (deliberate, for
    anti-VM-detection fidelity -- see win11-kvm.xml) blocks memory-state
    snapshots outright, and disk-only snapshots hit a separate, reproducible
    QEMU/libvirt bug where a freshly spawned process fails to open the base
    golden image on the resulting multi-layer backing chain, even though file
    permissions are provably fine (see #358's investigation).

    The golden image is already never written to (nothing here ever opens it
    read-write), so "revert to golden" just means: throw away the per-run CoW
    clone and make a fresh one, then boot that. This is a cold boot every run
    rather than a memory-state resume -- slower, but with no snapshot-machinery
    failure mode. Every detonation still starts from the identical golden
    state, which is what makes runs comparable and the guest disposable.

    start=False is for detonate_inguest() (#490): the whole point of staging
    the sample via virt-copy-in is that it happens BEFORE the domain (and
    therefore qemu) ever opens the disk -- libguestfs and a running qemu
    process cannot both hold the same qcow2 open (confirmed live earlier
    this session installing LOLDrivers into the golden image: a libguestfs
    appliance crash resulted from exactly this). The caller is responsible
    for calling virsh(['start', VM_DOMAIN]) itself once staging is done.
    """
    log.info(f"Resetting {VM_DOMAIN} to a fresh clone of {GOLDEN_IMAGE}")
    require_bridge_isolation()
    verify_golden_checksum()
    subprocess.run(
        [VIRSH_PATH, "--connect", LIBVIRT_URI, "destroy", VM_DOMAIN], capture_output=True, text=True
    )  # ignore: may already be stopped
    if VM_DISK.exists():
        VM_DISK.unlink()
    subprocess.run(
        ["qemu-img", "create", "-f", "qcow2", "-F", "qcow2", "-b", str(GOLDEN_IMAGE), str(VM_DISK)],
        check=True,
        capture_output=True,
        text=True,
    )
    # #100/#2023: verify the clone before booting it, not after -- offline,
    # via guestfish against the disk file directly, so this applies
    # identically whether the caller boots now (start=True) or stages a job
    # offline first (start=False, #490's default in-guest path, which
    # otherwise never establishes a live WinRM session at all). Must run
    # strictly before virsh start: libguestfs and a running qemu process
    # cannot both hold the same qcow2 open (see ntfsfix_disk()'s docstring
    # for the confirmed-live crash this exact ordering avoids).
    verify_golden_image_contents(VM_DISK)
    if start:
        virsh(["start", VM_DOMAIN])
        log.info("Domain reset and running")
    else:
        log.info("Fresh clone created; domain left stopped for offline staging")


# #100/#2023: the five-point checklist #100's own thread promised before
# every "revert to golden" and which fell through when #358/#361 replaced
# snapshot-revert with destroy-and-reclone (the snapshot step that would
# have owned it stopped existing; the checklist had nowhere to land).
# Verified against packer/scripts/04-tools.ps1 as it exists today
# (2026-09-01), not transcribed from #100's original wording -- the
# provisioner may have moved since:
#   - C:\Tools\Regshot\Regshot-x64-Unicode.exe        (04-tools.ps1 ~L363)
#   - C:\Tools\FakeNet\fakenet.exe                    (04-tools.ps1 ~L218)
#   - C:\Tools\FakeNet\configs\honeypot_fakenet.ini   (04-tools.ps1 ~L252-256)
#   - C:\Tools\SysinternalsSuite\Procmon64.exe         (installed as part of
#     the Sysinternals suite at 04-tools.ps1 ~L83; run from this path by
#     packer/scripts/11-detonation-orchestrator.ps1)
#   - the 'Inbox' and 'Logs' SMB shares (04-tools.ps1 ~L413-414), which
#     run_sample.py's own SAMPLE_SHARE/LOGS_SHARE constants above depend on
# #4227: the network is the gateway's job now (netgw.py profile windows), so
# FakeNet-NG and Regshot left the image; the tools the in-guest orchestrator
# (11-detonation-orchestrator.ps1 job v2) runs are what the check requires. The
# Inbox/Logs share check is unchanged (#956: never relax it).
GOLDEN_TOOL_FILES = {
    "Sysmon": "/Tools/SysinternalsSuite/Sysmon64.exe",
    "Procmon": "/Tools/SysinternalsSuite/Procmon64.exe",
    "autorunsc": "/Tools/SysinternalsSuite/autorunsc64.exe",
    "orchestrator": "/Analysis/orchestrator.ps1",
}
REQUIRED_SMB_SHARES = ("Inbox", "Logs")


def evaluate_golden_tools_check(file_present: dict, smb_share_names) -> list:
    """Pure pass/fail logic for the #100 checklist, split out from
    verify_golden_image_contents() so it can be unit tested against
    fabricated evidence without a real disk or guest (see
    test_run_sample_golden_check.py) -- the whole point of #2023 is that a
    check nobody ever ran against a *failing* golden image is
    indistinguishable from a check that always passes.

    `file_present` maps each GOLDEN_TOOL_FILES label to whether guestfish
    reported it present. `smb_share_names` is the set of share names decoded
    out of the offline SYSTEM hive by read_smb_share_names() -- an exact set
    membership test, not a substring search over raw export text. A
    substring test over the raw export is not meaningful here: virt-win-reg
    renders REG_MULTI_SZ as `hex(7):43,00,...` (UTF-16LE bytes), so the
    share name never appears as literal text to match against.

    Returns the list of missing items; empty means all five checks passed.
    """
    missing = [label for label, present in file_present.items() if not present]
    for share in REQUIRED_SMB_SHARES:
        if share not in smb_share_names:
            missing.append(f"SMB share '{share}'")
    return missing


def _guestfish_ro(args: list, disk_path: Path, timeout: int = 60) -> str:
    """Run a read-only guestfish command against `disk_path`'s own OS
    volume. `-i` (inspect) finds and mounts that volume automatically,
    read-only (`--ro`) -- no ntfsfix needed, matching ntfsfix_disk()'s own
    note that read-only libguestfs operations never need the dirty-bit
    workaround writes do.

    NOT usable for reading the Windows volume on an EL host: see
    _virt_ls_ro() below. Kept for anything that touches a filesystem
    libguestfs will mount from guestfish on either distro."""
    result = subprocess.run(
        [GUESTFISH_PATH, "--ro", "-a", str(disk_path), "-i"] + args,
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if result.returncode != 0:
        raise RuntimeError(f"guestfish {' '.join(args)} failed: {result.stderr.strip()}")
    return result.stdout


def _virt_ls_ro(guest_dir: str, disk_path: Path, timeout: int = 60) -> list:
    """List a directory inside the guest's own OS volume, read-only.

    virt-ls rather than `guestfish -i is-file`, because RHEL's
    libguestfs-winsupport permits NTFS only to the virt-* tools and refuses
    it to guestfish itself:

        libguestfs: error: mount: unsupported filesystem type

    Confirmed live on the Rocky homeserver (2026-09-05, #1609): every one of
    #100's four tool-file checks reported MISSING against a golden image that
    demonstrably contains all four -- `virt-ls -a <disk> /Tools/Regshot` lists
    Regshot-x64-Unicode.exe on the same host, in the same second. A content
    check that cannot read the disk must not answer "missing"; it is the same
    class of defect as #2023's "could not run" reported as a pass, inverted.

    Raises on failure rather than returning an empty list, so a check that did
    not run can never be read as a file that is not there.
    """
    result = subprocess.run(
        [VIRT_LS_PATH, "-a", str(disk_path), guest_dir],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if result.returncode != 0:
        raise RuntimeError(f"virt-ls {guest_dir} failed: {result.stderr.strip()}")
    return [line.strip() for line in result.stdout.splitlines() if line.strip()]


SMB_SHARES_KEY = r"HKLM\SYSTEM\ControlSet001\Services\LanmanServer\Shares"
_SHARES_SECTION = r"[HKEY_LOCAL_MACHINE\SYSTEM\ControlSet001\Services\LanmanServer\Shares]"


def decode_smb_share_names(reg_text: str) -> set:
    """Pull the defined share names out of virt-win-reg's export of the
    LanmanServer\\Shares key.

    Split out from read_smb_share_names() so the parse can be tested
    against real captured export text without a disk image (see
    test_run_sample_golden_check.py).

    Two properties of the real export drive this, both confirmed against
    a live Windows disk rather than assumed:

    - Each share is one REG_MULTI_SZ value rendered as
      `"Logs"=hex(7):43,00,41,00,...` -- UTF-16LE bytes, NUL-separated
      `Field=Value` pairs. `ShareName=` inside the decoded blob is the
      authoritative name, so that is what is read; the value name outside
      it agrees by convention but is not the definition.
    - The key has a `\\Shares\\Security` subkey that repeats the same value
      names against ACL blobs. Those describe permissions on a share, not
      the existence of one, so the scan is scoped to the Shares section
      itself and stops at the next `[...]` header.
    """
    names: set = set()
    in_section = False

    # .reg exports may wrap a long hex value across lines with a trailing
    # backslash; rejoin before parsing.
    joined: list = []
    for raw in reg_text.splitlines():
        if joined and joined[-1].endswith("\\"):
            joined[-1] = joined[-1][:-1] + raw.strip()
        else:
            joined.append(raw.strip())

    for line in joined:
        if line.startswith("["):
            in_section = line == _SHARES_SECTION
            continue
        if not in_section:
            continue
        match = re.match(r'^"([^"]+)"=hex\(7\):(.*)$', line)
        if not match:
            continue
        try:
            blob = bytes(int(b, 16) for b in match.group(2).split(",") if b.strip())
        except ValueError:
            continue
        for field in blob.decode("utf-16-le", errors="replace").split("\x00"):
            if field.startswith("ShareName="):
                name = field[len("ShareName=") :].strip()
                if name:
                    names.add(name)
    return names


def read_smb_share_names(disk_path: Path, timeout: int = 900) -> set:
    """Read the SMB share names defined in `disk_path`'s offline SYSTEM hive.

    Uses virt-win-reg, which is purpose-built for offline Windows registry
    reads and is already a declared dependency of this sandbox's tooling
    (see provision-loldrivers.sh's tool preflight). It is read-only unless
    handed a merge file, so this cannot modify the image.

    Not guestfish's `hivex-*` commands: `guestfish --ro -a DISK -i
    hivex-open --unsafe ...` exits 1 with `unrecognized option '--unsafe'`
    before it ever touches a disk (verified live), and
    `hivex-node-get-value` takes an integer node handle plus a key name and
    returns a value handle -- not a path, and not text. Reaching the value
    that way needs a hivex-root/node-get-child traversal per path segment,
    which virt-win-reg already implements correctly.

    Raises RuntimeError if the read fails. Callers must not convert that
    into a pass: see verify_golden_image_contents().
    """
    result = subprocess.run(
        [VIRT_WIN_REG_PATH, str(disk_path), SMB_SHARES_KEY],
        capture_output=True,
        text=True,
        timeout=timeout,
    )
    if result.returncode != 0:
        raise RuntimeError(
            f"Could not read {SMB_SHARES_KEY} from {disk_path} via "
            f"{VIRT_WIN_REG_PATH}: {result.stderr.strip()}. The SMB-share "
            "half of the #100 golden-image check could not run; refusing "
            "to report it as passed."
        )
    return decode_smb_share_names(result.stdout)


def verify_golden_image_contents(disk_path: Path):
    """Assert #100's five tools/shares are present on a freshly cloned
    disk before a detonation is allowed to proceed against it.

    Deliberately offline (guestfish against the qcow2 file itself, before
    virsh ever starts it) rather than a live WinRM probe after boot: it is
    cheap (no boot, no WinRM wait), and it applies identically to both
    revert_to_golden() call shapes -- immediate boot (start=True) and
    #490's default offline-staging path (start=False), which otherwise
    never establishes a live WinRM session in its normal course at all.

    Raises RuntimeError on any missing item, uncaught -- it propagates
    through detonate()/main() to a nonzero process exit, which
    run_pending.sh already turns into `.request.failed` next to the spool
    (the established pattern; see observe_with_early_stop()'s docstring
    for the same mechanism from the other direction). This is a content
    regression in the golden image itself, not a per-run fluke: every
    clone taken from the same golden image would fail identically until
    the image is rebuilt, so failing loudly here is exactly the point --
    a silently degraded report is what let #100 happen in the first place.
    """
    file_present = {}
    listings: dict = {}
    for label, guest_path in GOLDEN_TOOL_FILES.items():
        guest_dir, _, base = guest_path.rpartition("/")
        guest_dir = guest_dir or "/"
        if guest_dir not in listings:
            listings[guest_dir] = _virt_ls_ro(guest_dir, disk_path)
        # Windows paths are case-insensitive; virt-ls prints the on-disk case.
        file_present[label] = base.lower() in {e.lower() for e in listings[guest_dir]}

    # SMB share persistence lives in the registry, not the filesystem --
    # HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Shares. On disk
    # that's ControlSet001 (CurrentControlSet is a boot-time alias with no
    # hive of its own to read offline).
    #
    # This is NOT best-effort and does not degrade to a pass. An earlier
    # shape of this code caught every exception and substituted the
    # passing value, which made check 5 report success on every run
    # whether or not it had read anything -- the exact failure #2023
    # exists to prevent, reintroduced inside the fix for it. A check that
    # could not run is not a check that passed, so a read failure raises.
    smb_share_names = read_smb_share_names(disk_path)

    missing = evaluate_golden_tools_check(file_present, smb_share_names)
    if missing:
        raise RuntimeError(
            f"Golden image content check failed: missing {', '.join(missing)}. "
            "The provisioner (packer/scripts/04-tools.ps1) may have regressed "
            "-- see #100/#2023. Refusing to detonate against an incomplete "
            "golden image; rebuild it before retrying."
        )
    log.info(
        "Golden image content check passed (Sysmon, Procmon, autorunsc, orchestrator, Inbox/Logs shares present)"
    )


def ntfsfix_disk(disk_path: Path):
    """Clear NTFS's "dirty" bit on `disk_path` so libguestfs can write to it.

    #490, found live: a domain that was ever hard-killed (`virsh destroy`,
    exactly what the watchdog path below does on a timeout) leaves its NTFS
    volume flagged dirty -- Windows' own crash-consistency marker, same as
    what a real power-cut leaves behind. libguestfs's ntfs-3g refuses to
    mount a dirty volume read-write and virt-copy-in fails outright with
    "Read-only file system", even though the disk is provably writable at
    the block-device level. A CLEAN Stop-Computer shutdown does not set this
    bit -- confirmed live the same way: virt-copy-in only ever failed after
    a forced kill. ntfsfix (libguestfs's, not a real Windows chkdsk) clears
    the marker without repairing anything else, and is safe to run
    unconditionally before every stage-for-next-run virt-copy-in regardless
    of how the previous run ended, since it's a no-op on an already-clean
    volume. Read-only operations (virt-cat, virt-ls, virt-copy-out) never
    need this -- only writes do.
    """
    subprocess.run(
        [GUESTFISH_PATH, "-a", str(disk_path), "run", ":", "ntfsfix", "/dev/sda3"],
        capture_output=True,
        text=True,
        timeout=120,
    )  # best-effort: a clean-shutdown disk has nothing to fix, ntfsfix errors are not fatal here


# #480: HKLM\SOFTWARE + HKCU\Software are ~295K keys / 1M+ lines / ~230MB
# (reg.exe's real UTF-16LE output -- confirmed live) EVERY detonation
# re-captures as its "before" state, even though every run starts from an
# identical fresh clone of the same golden image -- that "before" state is
# always the same modulo boot-time churn. Caching it once per golden image
# and diffing each run's single "after" export against the cache instead
# removes one of the two ~8.5-minute reg.exe exports from every single
# detonation (measured live this session), at the cost of a one-time
# rebuild after each golden image change.
#
# The issue's own original suggestion -- hivexregedit directly against the
# golden image's own hive files, fully offline, no VM boot needed -- was
# tried first and confirmed NOT viable: hivexregedit's export format does
# not match reg.exe's closely enough to diff cleanly, even with
# --unsafe-printable-strings (confirmed live: hivexregedit wraps decoded
# strings as `str(1):"value"`, reg.exe emits bare `"value"`; reg.exe's
# real output also line-wraps long values in ways hivexregedit's single-
# line-per-value output doesn't -- 1.07M lines from hivexregedit vs 1.94M
# from the same hive's real reg.exe export, not just an encoding
# difference). A line-by-line diff between the two formats would flag
# nearly every value as "changed" even when nothing actually changed.
# The only reliable fix is generating the baseline with the SAME tool
# that generates the per-run "after" export: reg.exe, in-guest, booting
# the golden image directly (same pattern already used this session for
# baking fixes into it) rather than the disposable per-run overlay.
REGISTRY_BASELINE_DIR = GOLDEN_IMAGE.with_suffix(GOLDEN_IMAGE.suffix + ".registry-baseline")
KVM_XML_TEMPLATE = Path(__file__).resolve().parent.parent / "packer" / "win11-kvm.xml"


def _registry_baseline_stamp() -> str:
    stat = GOLDEN_IMAGE.stat()
    return f"{int(stat.st_mtime)}-{stat.st_size}"


def registry_baseline_stale() -> bool:
    stamp_file = REGISTRY_BASELINE_DIR / "stamp.txt"
    hklm = REGISTRY_BASELINE_DIR / "reg_hklm_baseline.reg"
    hkcu = REGISTRY_BASELINE_DIR / "reg_hkcu_baseline.reg"
    if not (stamp_file.exists() and hklm.exists() and hkcu.exists()):
        return True
    return stamp_file.read_text().strip() != _registry_baseline_stamp()


def regenerate_registry_baseline():
    """Boot a throwaway CoW clone of the golden image (NOT the golden
    image itself), capture HKLM\\SOFTWARE + HKCU\\Software with the exact
    reg.exe command the in-guest orchestrator uses for its own "after"
    snapshot, cache the result, then shut the temporary domain down,
    undefine it, and discard the clone. Only runs when
    registry_baseline_stale() says the cache doesn't match the golden
    image's current mtime+size -- i.e. once per golden image rebuild, not
    once per detonation.

    Found live: an earlier version of this function booted the golden
    image directly, matching the boot-edit-shutdown pattern used
    elsewhere this session to deliberately bake fixes into it -- but this
    function does NOT intend to modify the golden image, and Windows
    writes real disk state on every boot regardless of guest-side intent
    (event log entries, service/scheduler bookkeeping, etc.), which
    silently changed the golden image's own checksum and broke
    verify_golden_checksum() on the very next detonation. A CoW clone
    absorbs all of that boot churn in its own disposable overlay layer;
    the golden image underneath is never opened read-write at all, same
    guarantee revert_to_golden() already depends on for every real
    detonation.

    This is the one place in the #490 in-guest flow that still touches
    WinRM: it boots a throwaway domain solely for this maintenance
    capture, never the domain a sample runs in, and never overlaps with a
    real detonation (revert_to_golden() always destroys VM_DOMAIN first).
    """
    if winrm is None:
        raise RuntimeError("pywinrm not installed. Run: pip install pywinrm")
    log.info(
        "Registry baseline stale or missing -- regenerating from golden image (one-time per rebuild)"
    )
    REGISTRY_BASELINE_DIR.mkdir(parents=True, exist_ok=True)

    edit_domain = f"{VM_DOMAIN}-baseline-regen"
    nvram_src = Path(f"/var/lib/libvirt/qemu/nvram/{VM_DOMAIN}_VARS.qcow2")
    nvram_dst = Path(f"/var/lib/libvirt/qemu/nvram/{edit_domain}_VARS.qcow2")
    clone_disk = VM_DISK.with_name(f"{edit_domain}.qcow2")

    require_bridge_isolation()
    verify_golden_checksum()
    clone_disk.unlink(missing_ok=True)
    subprocess.run(
        [
            "qemu-img",
            "create",
            "-f",
            "qcow2",
            "-F",
            "qcow2",
            "-b",
            str(GOLDEN_IMAGE),
            str(clone_disk),
        ],
        check=True,
        capture_output=True,
        text=True,
    )

    xml = KVM_XML_TEMPLATE.read_text()
    xml = xml.replace(f"<name>{VM_DOMAIN}</name>", f"<name>{edit_domain}</name>")
    xml = xml.replace(str(VM_DISK), str(clone_disk))
    xml = xml.replace(f"{VM_DOMAIN}_VARS.qcow2", f"{edit_domain}_VARS.qcow2")

    subprocess.run(["cp", str(nvram_src), str(nvram_dst)], check=True)
    subprocess.run(["chown", "libvirt-qemu:kvm", str(nvram_dst)], check=True)

    # #4462: a private, randomly named file (mkstemp: 0600, created exclusively), not a
    # fixed name in the shared /tmp that a local user could pre-create or symlink before
    # root writes the domain XML that `virsh define` then reads.
    xml_fd, xml_name = tempfile.mkstemp(prefix=f"{edit_domain}-", suffix=".xml")
    xml_tmp = Path(xml_name)
    with os.fdopen(xml_fd, "w") as xml_file:
        xml_file.write(xml)

    try:
        virsh(["define", str(xml_tmp)])
        virsh(["start", edit_domain])
        log.info(f"{edit_domain} booted for registry baseline capture; waiting for WinRM")

        deadline = time.time() + 300
        while time.time() < deadline:
            try:
                session = winrm.Session(
                    VM_HOST,
                    auth=(VM_USER, VM_PASS),
                    transport="ntlm",
                    server_cert_validation="ignore",
                    operation_timeout_sec=10,
                )
                if "ready" in session.run_ps("Write-Output ready").std_out.decode():
                    break
            except Exception:
                pass
            time.sleep(5)
        else:
            raise TimeoutError("WinRM never came up on the baseline-capture boot")

        session = winrm.Session(
            VM_HOST,
            auth=(VM_USER, VM_PASS),
            transport="ntlm",
            server_cert_validation="ignore",
            read_timeout_sec=60,
            operation_timeout_sec=50,
        )
        # C:\Logs, not C:\Windows\Temp -- the WinRM session writes it locally
        # via ordinary NTFS permissions regardless of the Logs SMB share's
        # own ReadAccess-only grant (that only governs remote SMB clients,
        # like the smbclient pull below), and C:\Logs is already the
        # account's normal working directory for every other artifact this
        # pipeline writes.
        session.run_ps("reg.exe export HKLM\\SOFTWARE C:\\Logs\\baseline_hklm.reg /y")
        session.run_ps("reg.exe export HKCU\\Software C:\\Logs\\baseline_hkcu.reg /y")

        for remote, local in (
            ("baseline_hklm.reg", REGISTRY_BASELINE_DIR / "reg_hklm_baseline.reg"),
            ("baseline_hkcu.reg", REGISTRY_BASELINE_DIR / "reg_hkcu_baseline.reg"),
        ):
            subprocess.run(
                [
                    "smbclient",
                    f"\\\\{VM_HOST}\\Logs",
                    "-U",
                    f"{VM_USER}%{VM_PASS}",
                    "-c",
                    f"get {remote} {local}",
                ],
                check=True,
                capture_output=True,
                timeout=60,
            )

        session.run_ps("Stop-Computer -Force")
        shutoff_deadline = time.time() + 120
        while time.time() < shutoff_deadline:
            if "shut off" in virsh(["domstate", edit_domain]):
                break
            time.sleep(5)
        else:
            subprocess.run(
                [VIRSH_PATH, "--connect", LIBVIRT_URI, "destroy", edit_domain],
                capture_output=True,
                text=True,
            )
    finally:
        subprocess.run(
            [VIRSH_PATH, "--connect", LIBVIRT_URI, "undefine", edit_domain, "--nvram"],
            capture_output=True,
            text=True,
        )
        nvram_dst.unlink(missing_ok=True)
        xml_tmp.unlink(missing_ok=True)
        clone_disk.unlink(missing_ok=True)

    (REGISTRY_BASELINE_DIR / "stamp.txt").write_text(_registry_baseline_stamp())
    log.info(f"Registry baseline regenerated: {REGISTRY_BASELINE_DIR}")


def diff_registry_against_baseline(out_dir: Path):
    """Diff each run's single "after" registry export (from the in-guest
    orchestrator's regshot_after step) against the cached golden-image
    baseline, host-side, writing regshot_diff.txt into out_dir.

    Both files are reg.exe's own UTF-16LE output -- the whole point of
    generating the baseline with reg.exe rather than hivexregedit -- so a
    plain line-level diff is meaningful without any format normalization.
    Uses Python's difflib rather than shelling out to `diff`/`fc.exe`: no
    encoding/quoting concerns, and the output format (unified diff,
    `+`/`-` prefixed lines) is what export_result.py's parser expects.
    """
    import difflib

    if registry_baseline_stale():
        if os.environ.get("WINDOWS_SANDBOX_REGISTRY_BASELINE", "") != "1":
            log.info(
                "no registry baseline for this golden image; registry changes come from Sysmon (#4227)"
            )
            return
        regenerate_registry_baseline()

    lines_out = []
    for hive, label in (("hklm", "HKLM\\SOFTWARE"), ("hkcu", "HKCU\\Software")):
        baseline_path = REGISTRY_BASELINE_DIR / f"reg_{hive}_baseline.reg"
        after_path = out_dir / f"reg_{hive}_after.reg"
        if not after_path.exists():
            continue
        baseline_text = baseline_path.read_bytes().decode("utf-16", errors="replace").splitlines()
        after_text = after_path.read_bytes().decode("utf-16", errors="replace").splitlines()
        lines_out.append(f"=== {label} ===")
        lines_out.extend(
            difflib.unified_diff(
                baseline_text,
                after_text,
                fromfile=f"{hive}_baseline",
                tofile=f"{hive}_after",
                lineterm="",
            )
        )
    (out_dir / "regshot_diff.txt").write_text("\n".join(lines_out), encoding="utf-8")


def winrm_run(ps_command: str, timeout: int = 60) -> dict:
    """Execute PowerShell command on the Windows VM via WinRM, bounded by
    `timeout` wall-clock seconds.

    #438: the `timeout` parameter used to be accepted and never used --
    session.run_ps() was called directly, completely unbounded. Confirmed
    live: two separate real detonation attempts against this exact image
    both failed at *exactly* their wait_for_winrm() deadline (120s, then
    300s after that was raised) with no "WinRM ready" log in between,
    while a plain external winrm.Session probe run by hand *during* that
    same 300s window succeeded immediately. That is the signature of one
    stuck session.run_ps() call eating the entire budget on its first
    attempt, not a real shortage of wait time -- WinRM was actually
    reachable well before the deadline, but wait_for_winrm()'s retry loop
    never got a second attempt to notice.
    session.run_ps() alone cannot be bounded by read_timeout_sec/
    operation_timeout_sec -- those only bound a single poll round-trip of
    WinRM's own long-poll Receive operation, not the overall call -- so
    the only way to actually bound it is to run it in a thread and give up
    waiting on that thread. Same pattern as verify_vm_detection.py's own
    winrm_run(), which already documents and solves this exact problem;
    ported here rather than re-derived.
    """
    if winrm is None:
        raise RuntimeError("pywinrm not installed. Run: pip install pywinrm")
    session = winrm.Session(
        VM_HOST,
        auth=(VM_USER, VM_PASS),
        transport="ntlm",
        server_cert_validation="ignore",
        read_timeout_sec=30,
        operation_timeout_sec=20,
    )
    import concurrent.futures

    # Deliberately not `with ThreadPoolExecutor(...) as pool:` -- that
    # form's __exit__ calls shutdown(wait=True), which blocks synchronously
    # until the abandoned thread finishes before the TimeoutError below can
    # even propagate, silently defeating the timeout this function exists
    # to provide (verify_vm_detection.py confirmed this live). No
    # shutdown() call at all is deliberate: the pool and its one thread are
    # simply dropped on timeout, since there is no way to forcibly kill a
    # thread blocked inside pywinrm's HTTP call anyway.
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=1)
    future = pool.submit(session.run_ps, ps_command)
    try:
        result = future.result(timeout=timeout)
    except concurrent.futures.TimeoutError:
        raise TimeoutError(
            f"WinRM command did not return within {timeout}s -- likely hung "
            f"on the guest or mid-connect. The underlying thread is "
            f"abandoned, not killed."
        ) from None
    return {
        "stdout": result.std_out.decode("utf-8", errors="replace"),
        "stderr": result.std_err.decode("utf-8", errors="replace"),
        "status_code": result.status_code,
    }


def wait_for_winrm(max_wait: int = 300):
    """Wait until WinRM is responsive.

    max_wait was 120 (#438): confirmed live against this exact image on
    this host, that is not enough. A real detonation attempt (the first
    one run through the newly-implemented hash-resolution handoff, #47)
    hit the 120s deadline and raised TimeoutError with no sign WinRM was
    ever close to answering -- not a near-miss, a real shortfall. This
    domain boots secure boot + TPM (swtpm) + a full AutoLogon ->
    FirstLogonCommands -> WinRM-enable chain on 16GB RAM, and
    kvm_manage.sh's own revert command already documents "~1-2min
    (cold boot)" for this -- 120s sits at the bottom edge of that range
    with no margin, not comfortably inside it, and this run landed on the
    wrong side of it. 300s gives real headroom above the documented
    range instead of another unexamined guess at the boundary.
    """
    deadline = time.time() + max_wait
    attempt = 0
    last_error = None
    while time.time() < deadline:
        attempt += 1
        try:
            result = winrm_run("Write-Output ready", timeout=10)
            if "ready" in result["stdout"]:
                log.info("WinRM ready (attempt %d)", attempt)
                return
            log.warning(
                "WinRM attempt %d: connected but unexpected output: %r", attempt, result["stdout"]
            )
        except Exception as exc:
            # #438: this used to be `except Exception: pass` -- every
            # attempt's real failure reason was thrown away, so two
            # separate real detonation failures (both dying at *exactly*
            # their deadline, both with WinRM independently confirmed
            # reachable during the same window via a manual probe) gave no
            # way to tell whether attempts were hanging, erroring, or
            # something else. Logging the exception is what makes the next
            # failure diagnostic instead of another blind guess.
            last_error = f"{type(exc).__name__}: {exc}"
            log.warning("WinRM attempt %d failed: %s", attempt, last_error)
        time.sleep(5)
    raise TimeoutError(
        f"WinRM not responsive after boot ({attempt} attempts over {max_wait}s); "
        f"last error: {last_error}"
    )


def copy_sample_to_vm(sample_path: Path, sha: str):
    """Copy sample to C:\\Inbox\\ via SMB (#956 -- was C:\\Samples\\)."""
    dest_name = f"{sha[:16]}.exe"
    # Mount SMB share and copy
    result = subprocess.run(
        [
            "smbclient",
            SAMPLE_SHARE,
            "-U",
            f"{VM_USER}%{VM_PASS}",
            "-c",
            f"put {sample_path} {dest_name}",
        ],
        capture_output=True,
        timeout=60,
    )
    # #2252: an SMB hiccup (share briefly unavailable post-boot, auth blip,
    # transient reset) used to return here unchecked -- the sample never
    # lands in C:\Inbox, but the caller has no way to know and the run
    # sails through to a false 'completed' result with every IOC field
    # empty. smbclient exits non-zero on a failed `put` inside `-c`.
    if result.returncode != 0:
        raise RuntimeError(
            f"smbclient put failed (rc={result.returncode}): "
            f"{result.stderr.decode(errors='replace').strip()}"
        )
    log.info(f"Sample copied to VM as {dest_name}")
    return f"C:\\Inbox\\{dest_name}"


def start_procmon():
    """Start ProcMon on Windows VM."""
    winrm_run(
        "Start-Process C:\\Tools\\SysinternalsSuite\\Procmon64.exe "
        '-ArgumentList "/AcceptEula /Quiet /BackingFile C:\\Logs\\procmon.pml" '
        "-WindowStyle Hidden"
    )
    log.info("ProcMon started")
    time.sleep(3)


def start_fakenet():
    """Start FakeNet-NG on Windows VM."""
    winrm_run(
        "Start-Process powershell "
        '-ArgumentList "-Command C:\\Tools\\FakeNet\\fakenet.exe '
        "-c C:\\Tools\\FakeNet\\configs\\honeypot_fakenet.ini "
        '-l C:\\Logs\\fakenet_log.txt" '
        "-WindowStyle Hidden"
    )
    log.info("FakeNet-NG started")
    time.sleep(5)


def run_and_wait_via_cim(command_line: str, poll_timeout: int = 60):
    """Launch `command_line` via Win32_Process.Create and poll until it
    exits, instead of `Start-Process -Wait`.

    #444: regshot_before() using `Start-Process ... -Wait` never returns
    within winrm_run()'s 60s bound -- the same failure mode already
    root-caused for the GHOSTS client launch (sandbox/ghosts/orchestrate):
    `Start-Process -Wait` (with or without output redirection) does not
    reliably signal completion back through this WinRM path, for reasons
    never fully root-caused. `Win32_Process.Create` via `Invoke-CimMethod`
    is the reliable launch mechanism instead -- it returns immediately with
    a PID, so waiting for completion has to be done explicitly here by
    polling `Get-Process`, rather than relying on the launch call itself to
    block.
    """
    # command_line is embedded in a PowerShell double-quoted string below;
    # any unescaped " in it closes that string early and corrupts the whole
    # expression -- confirmed live: Win32_Process.Create silently returned
    # nothing for a command_line containing raw quotes. PowerShell escapes
    # an embedded " as "" inside a double-quoted string.
    escaped_command_line = command_line.replace('"', '""')
    result = winrm_run(
        f"$r = Invoke-CimMethod -ClassName Win32_Process -MethodName Create "
        f'-Arguments @{{CommandLine="{escaped_command_line}"}}; '
        f'"PID:$($r.ProcessId) RC:$($r.ReturnValue)"'
    )
    m = re.search(r"PID:(\d+) RC:(\d+)", result["stdout"])
    if not m or m.group(2) != "0":
        raise RuntimeError(
            f"Win32_Process.Create failed for {command_line!r}: {result['stdout']!r}"
        )
    pid = m.group(1)

    deadline = time.time() + poll_timeout
    while time.time() < deadline:
        check = winrm_run(
            f'if (Get-Process -Id {pid} -ErrorAction SilentlyContinue) {{"RUNNING"}} else {{"EXITED"}}'
        )
        if "EXITED" in check["stdout"]:
            return
        time.sleep(2)
    raise TimeoutError(f"PID {pid} ({command_line!r}) still running after {poll_timeout}s")


# #444: Regshot-x64-Unicode.exe is a GUI-only tool -- its own upstream
# ReadMe documents nothing but a click-through workflow (1st shot button,
# run the sample, 2nd shot button, Compare button); the `/s1 /na` and
# `/s2 /o ...` flags the original code passed were never a real, documented
# automation interface. Confirmed live two ways: launched via
# run_and_wait_via_cim (Session 0) the process never exits; launched via a
# scheduled task with LogonType Interactive (Session 1, Responding=True,
# matching the GHOSTS Session-0-launch fix) it *still* never exits after
# taking shot 1 -- it's genuinely designed to stay open holding shot-1
# state, not to run headless. `Start-Process ... -Wait` was never going to
# return regardless of transport quirks.
#
# Replaced with native reg.exe export + fc.exe diff: both are compiled
# console tools that actually exit on their own, so run_and_wait_via_cim's
# poll-for-exit works correctly against them (unlike Regshot). Exports
# HKLM\SOFTWARE and HKCU\Software in full -- no subtree filtering -- per
# explicit direction that every changed/new value must be visible;
# performance is not a constraint here. Measured live against this golden
# image: ~295K keys / 1M+ lines / 120MB for HKLM\SOFTWARE alone, dominated
# (>99.9%) by the Microsoft/Classes/WOW6432Node subtrees -- captured
# anyway, not excluded; #480 tracks a golden-image-baseline-cache approach
# to avoid recomputing/restoring that redundant bulk on every single run,
# and #481 tracks a better dedup technique for the resulting near-duplicate
# artifact files in general.
def _reg_export(hive_path: str, out_file: str):
    # No quotes around hive_path/out_file: run_and_wait_via_cim already
    # wraps the whole command_line in its own double-quoted
    # CommandLine="..." PowerShell string, and neither argument here ever
    # contains a space -- adding inner quotes closes that outer string
    # early at the first one, corrupting the PowerShell expression
    # (confirmed live: Win32_Process.Create silently returned nothing).
    run_and_wait_via_cim(
        f"cmd.exe /c reg.exe export {hive_path} {out_file} /y",
        poll_timeout=300,
    )


def regshot_before():
    _reg_export("HKLM\\SOFTWARE", "C:\\Logs\\reg_hklm_before.reg")
    _reg_export("HKCU\\Software", "C:\\Logs\\reg_hkcu_before.reg")
    log.info("Registry snapshot: before state exported")


# #295: Regshot's registry diff shows keys/values that changed, but doesn't
# specifically enumerate what got registered to run at startup/logon (Run
# keys, scheduled tasks, services, WMI subscriptions, Winlogon helper DLLs
# — all in Autoruns' scope). Sysinternals Suite (04-tools.ps1) already
# installs autorunsc.exe for Sysmon/Procmon; this is the first thing that
# actually invokes it.
_AUTORUNSC_RESOLVE = (
    "$autorunsc = @('C:\\Tools\\SysinternalsSuite\\autorunsc64.exe', "
    "'C:\\Tools\\SysinternalsSuite\\autorunsc.exe') "
    "| Where-Object { Test-Path $_ } | Select-Object -First 1; "
)


def autoruns_before():
    winrm_run(
        _AUTORUNSC_RESOLVE + "& $autorunsc -a * -c -accepteula > C:\\Logs\\autoruns_before.csv; "
        "Get-Service | ConvertTo-Csv -NoTypeInformation "
        "| Out-File C:\\Logs\\services_before.csv",
        timeout=120,
    )
    log.info("Autoruns + service list: first snapshot taken")


def autoruns_after():
    winrm_run(
        _AUTORUNSC_RESOLVE + "& $autorunsc -a * -c -accepteula > C:\\Logs\\autoruns_after.csv; "
        "Get-Service | ConvertTo-Csv -NoTypeInformation "
        "| Out-File C:\\Logs\\services_after.csv; "
        "Compare-Object -ReferenceObject (Get-Content C:\\Logs\\autoruns_before.csv) "
        "-DifferenceObject (Get-Content C:\\Logs\\autoruns_after.csv) "
        "| Out-File C:\\Logs\\autoruns_diff.txt; "
        "Compare-Object -ReferenceObject (Get-Content C:\\Logs\\services_before.csv) "
        "-DifferenceObject (Get-Content C:\\Logs\\services_after.csv) "
        "| Out-File C:\\Logs\\services_diff.txt",
        timeout=120,
    )
    log.info("Autoruns + service list: second snapshot + diff saved")


def execute_sample(vm_path: str):
    """Execute the sample on the Windows VM."""
    log.info(f"Executing sample: {vm_path}")
    result = winrm_run(
        f'$proc = Start-Process -FilePath "{vm_path}" '
        "-PassThru -WindowStyle Normal; "
        f'Write-Output "PID: $($proc.Id)"'
    )
    # #2252: a delivery failure upstream (the sample never actually landed
    # in C:\Inbox) makes Start-Process error out ("cannot find path
    # C:\Inbox\<sha>.exe") -- both the non-zero status_code and the missing
    # "PID:" line were previously discarded, so this looked identical to a
    # real execution to every caller downstream.
    if result["status_code"] != 0 or "PID:" not in result["stdout"]:
        raise RuntimeError(
            f"execute_sample: Start-Process did not report a PID "
            f"(status_code={result['status_code']}): "
            f"stdout={result['stdout'].strip()!r} stderr={result['stderr'].strip()!r}"
        )


def regshot_after():
    _reg_export("HKLM\\SOFTWARE", "C:\\Logs\\reg_hklm_after.reg")
    _reg_export("HKCU\\Software", "C:\\Logs\\reg_hkcu_after.reg")
    # fc.exe /n: native, fast, line-numbered diff -- no PowerShell per-line
    # pipeline overhead across files this large. .reg files are UTF-16LE;
    # /u tells fc.exe to compare as Unicode text rather than binary.
    run_and_wait_via_cim(
        'cmd.exe /c "('
        "echo === HKLM\\SOFTWARE === & "
        "fc.exe /n /u C:\\Logs\\reg_hklm_before.reg C:\\Logs\\reg_hklm_after.reg & "
        "echo === HKCU\\Software === & "
        "fc.exe /n /u C:\\Logs\\reg_hkcu_before.reg C:\\Logs\\reg_hkcu_after.reg"
        ') > C:\\Logs\\regshot_diff.txt"',
        poll_timeout=300,
    )
    log.info("Registry snapshot: after state exported, diff saved")


def stop_procmon():
    # /Terminate, not Stop-Process -Force: confirmed live (#502) that a raw
    # process kill never gives Procmon's own shutdown code a chance to
    # signal its kernel-mode minifilter (PROCMON24) to detach. The filter
    # stays attached ("0 instances", per fltmc filters) and refuses manual
    # unload (fltmc unload PROCMON24 -> 0x801f0010 / ERROR_FLT_DO_NOT_DETACH
    # / "Do not detach the filter from the volume at this time.") until the
    # guest reboots. /Terminate is Procmon's own documented clean-shutdown
    # flag and, confirmed live, the filter unloads cleanly afterward (gone
    # from fltmc filters entirely, not just 0 instances).
    winrm_run("C:\\Tools\\SysinternalsSuite\\Procmon64.exe /Terminate")
    # Export to CSV. Originally assumed a too-short timeout (a real 30min
    # capture didn't finish exporting within 60s) -- that theory is wrong.
    # Confirmed live: a *tiny* (~20s) capture's export still hadn't finished
    # after 300s, in both Session 0 (CIM launch) and Session 1 (scheduled
    # task, LogonType Interactive) -- ruling out both "just needs more time
    # for a big file" and the Session-0-vs-interactive pattern that explained
    # Regshot's and the GHOSTS client's hangs. The process stays
    # Responding=True with no visible window/dialog the whole time, so it
    # isn't stuck on an un-dismissable prompt either.
    #
    # Re-confirmed live (#502, after landing the /Terminate fix above): this
    # export hang is a genuinely separate problem from the filter-unload
    # issue, not a symptom of it -- reproduced on a freshly /Terminate'd
    # instance (filter cleanly unloaded, confirmed absent from fltmc filters)
    # against a brand-new, ~20s capture, and the export still hadn't produced
    # a .csv after 300+s. Root cause still not found; tracked as a real bug
    # rather than guessed at further live. Not fatal: a missing procmon.csv
    # is far better than losing the entire report, same philosophy as
    # Regshot's MISSING marker when that tool wasn't installed -- this is
    # the one non-essential step in the whole sequence (Sysmon + registry
    # snapshots + autoruns diff cover most of the same ground) and must not
    # cost every other artifact a fully successful run already produced.
    try:
        run_and_wait_via_cim(
            "C:\\Tools\\SysinternalsSuite\\Procmon64.exe "
            "/OpenLog C:\\Logs\\procmon.pml /SaveAs C:\\Logs\\procmon.csv /Quiet",
            poll_timeout=300,
        )
        log.info("ProcMon stopped + exported to CSV")
    except Exception:
        log.error("ProcMon CSV export failed or timed out -- continuing without it", exc_info=True)


def collect_artifacts(sha: str, out_dir: Path):
    """Copy all artifacts from Windows VM to local analysis dir."""
    out_dir.mkdir(parents=True, exist_ok=True)

    # Export Sysmon EVTX
    winrm_run("wevtutil epl Microsoft-Windows-Sysmon/Operational C:\\Logs\\sysmon.evtx")
    # Export PowerShell ScriptBlock EVTX
    winrm_run(
        "wevtutil epl Microsoft-Windows-PowerShell/Operational "
        "C:\\Logs\\powershell_scriptblock.evtx"
    )

    # #2252: sysmon.evtx / powershell_scriptblock.evtx are the core Windows
    # Event Log telemetry this whole detonation exists to capture -- both
    # were just freshly (re)created by the wevtutil calls immediately
    # above, in this same run, so unlike everything else pulled below they
    # are never legitimately absent. An unchecked failure here (an SMB
    # hiccup, same class as copy_sample_to_vm/execute_sample) silently
    # produced a "completed" result with no process/network telemetry --
    # exactly the false-clean shape this issue is about. Checked eagerly,
    # separate from the best-effort loop below.
    for fname in ("sysmon.evtx", "powershell_scriptblock.evtx"):
        result = subprocess.run(
            [
                "smbclient",
                LOGS_SHARE,
                "-U",
                f"{VM_USER}%{VM_PASS}",
                "-c",
                f"get {fname} {out_dir}/{fname}",
            ],
            capture_output=True,
            timeout=60,
        )
        if result.returncode != 0:
            raise RuntimeError(
                f"smbclient get {fname} failed (rc={result.returncode}): "
                f"{result.stderr.decode(errors='replace').strip()}"
            )

    # Mount share and download everything else. Best-effort, deliberately
    # not hard-failed like the two essential files above: procmon.csv can
    # legitimately be missing (stop_procmon()'s own export step already
    # tolerates that), regshot_diff.txt/autoruns/services files depend on
    # tools this image may not have installed, and none of these carry the
    # core telemetry sysmon/PowerShell logging does. A failure here is
    # still worth knowing about, so it's logged rather than silently
    # discarded as before.
    files_to_get = [
        "procmon.csv",
        "regshot_diff.txt",
        # #480 tracks storing these efficiently (golden-image baseline
        # cache + ES pipeline); for now they're pulled as plain artifact
        # files like everything else here, full and unfiltered per #444.
        "reg_hklm_before.reg",
        "reg_hklm_after.reg",
        "reg_hkcu_before.reg",
        "reg_hkcu_after.reg",
        "fakenet_log.txt",
        # #295: persistence diff -- what the sample registered to run at
        # startup/logon, not just what Regshot's registry diff happened to
        # show.
        "autoruns_before.csv",
        "autoruns_after.csv",
        "autoruns_diff.txt",
        "services_before.csv",
        "services_after.csv",
        "services_diff.txt",
    ]
    for fname in files_to_get:
        result = subprocess.run(
            [
                "smbclient",
                LOGS_SHARE,
                "-U",
                f"{VM_USER}%{VM_PASS}",
                "-c",
                f"get {fname} {out_dir}/{fname}",
            ],
            capture_output=True,
            timeout=60,
        )
        if result.returncode != 0:
            log.warning(
                f"smbclient get {fname} failed (rc={result.returncode}), "
                f"continuing without it: {result.stderr.decode(errors='replace').strip()}"
            )

    # Get PS transcripts dir
    subprocess.run(
        [
            "smbclient",
            f"\\\\{VM_HOST}\\Logs",
            "-U",
            f"{VM_USER}%{VM_PASS}",
            "-c",
            "recurse; mget PSTranscripts\\*",
        ],
        cwd=str(out_dir),
        capture_output=True,
        timeout=60,
    )

    # Get FakeNet downloaded files
    subprocess.run(
        [
            "smbclient",
            LOGS_SHARE,
            "-U",
            f"{VM_USER}%{VM_PASS}",
            "-c",
            "recurse; mget fakenet_downloads\\*",
        ],
        cwd=str(out_dir),
        capture_output=True,
        timeout=60,
    )

    # #2563: [Diverter] DumpPacketsFilePrefix in honeypot_fakenet.ini now
    # writes real pcaps under C:\Logs\fakenet_packets (04-tools.ps1
    # pre-creates the tree); pull them out the same way as the downloads.
    subprocess.run(
        [
            "smbclient",
            LOGS_SHARE,
            "-U",
            f"{VM_USER}%{VM_PASS}",
            "-c",
            "recurse; mget fakenet_packets\\*",
        ],
        cwd=str(out_dir),
        capture_output=True,
        timeout=60,
    )

    log.info(f"Artifacts collected to {out_dir}")


def capture_memory_dump(out_dir: Path):
    """#296: a `virsh dump --memory-only`, taken from the host while the
    guest is still running -- right after the observation window, before
    the sample is torn down -- and analyzed afterward with Volatility 3
    (windows.pslist, malfind, netscan). Unlike every other artifact this
    orchestrator collects (Sysmon EVTX, Procmon CSV, Regshot/Autoruns
    diffs), all written to disk inside a guest the sample has full control
    of, this crosses the same trust boundary the snapshot-revert already
    uses: virsh on the host, never anything the guest itself controls. It
    survives a sample that detects the sandbox and self-terminates cleanly
    before writing any of the guest-side artifacts.

    Best-effort: a dump failure (e.g. libvirt built without live-dump
    support) must not fail the whole detonation over one optional artifact.
    """
    mem_path = out_dir / "memory.dmp"
    log.info("Capturing guest memory (virsh dump --memory-only)...")
    try:
        virsh(["dump", VM_DOMAIN, str(mem_path), "--memory-only"], timeout=600)
        log.info(f"Memory dump written: {mem_path}")
    except Exception:
        log.error("Memory dump failed; continuing without it", exc_info=True)


def post_process(out_dir: Path, sample_path: Path = None):
    """Steps 12-14 of the run cycle: IOCs, the readable report, then the
    dashboard-facing result JSON.

    All three are derived products. The artifacts in out_dir are the
    evidence, and they are already on disk by the time this runs — so a
    parser that chokes on a malformed EVTX must not be allowed to fail the
    detonation and make the worker retry a sample that already ran. Each
    step is logged and stepped over; re-running any of them by hand against
    out_dir is safe and idempotent.

    sample_path (#482): the original sample never gets copied into out_dir
    by collect_artifacts()/collect_artifacts_offline() (only the artifacts
    it produced running do), so it has to be threaded through from
    detonate() for extract_iocs.py's static-string IOC pass to have
    anything to read.
    """
    try:
        from extract_iocs import extract_all

        extract_all(out_dir, sample_path)
    except Exception:
        log.error("IOC extraction failed; artifacts are unaffected", exc_info=True)

    try:
        from generate_report import build_report

        build_report(out_dir)
    except Exception:
        log.error("Report generation failed; artifacts are unaffected", exc_info=True)

    # #53: every artifact-collection step above can succeed while the
    # dashboard still shows nothing at all -- it only reads
    # {ARTIFACT_DIR}/windows-{job}.json (flat, not the per-sha256 out_dir
    # these steps write into), and nothing wrote one until this. Found live
    # when a fully successful run produced report.html and every raw
    # artifact but never appeared on /sandbox.
    try:
        from export_result import write_result

        written = write_result(out_dir, ARTIFACT_DIR)
        log.info(f"Dashboard result written: {written}")
    except Exception:
        log.error(
            "Dashboard result JSON export failed; other artifacts are unaffected", exc_info=True
        )


def observe_with_early_stop(requested_secs: int) -> float:
    """Wait up to `requested_secs`, but return early -- gracefully, not by
    raising -- if STOP_EARLY_SENTINEL appears during the wait.

    A plain `time.sleep(OBS_SECS)` (the previous implementation) can only be
    cut short by killing the process, which skips straight to detonate()'s
    cleanup revert and marks the whole run failed: regshot_after(),
    autoruns_after(), stop_procmon(), collect_artifacts(), and
    post_process() never run, so there is no report, just a
    .request.failed. That is fine for a genuine failure, wrong for
    deliberately shortening a run's observation time (e.g. while tuning
    OBSERVATION_SECS, or reacting to a sample that's clearly done
    interesting things already) -- exactly the "adjust the dynamic
    runtime" case this exists for.

    Polls in short increments instead of one blocking call, checking for
    the sentinel each time; on finding it, logs the shortfall, removes the
    sentinel (so it doesn't also cut short the *next* run), and returns
    control to detonate() at the exact point a full-duration sleep would
    have -- the rest of the sequence proceeds completely normally.

    Returns the number of seconds actually waited, for the caller to record
    in metadata.json alongside the requested duration.
    """
    poll_interval = 2
    elapsed = 0
    while elapsed < requested_secs:
        if STOP_EARLY_SENTINEL.exists():
            log.info(
                f"Observation cut short by {STOP_EARLY_SENTINEL} after "
                f"{elapsed}s (requested {requested_secs}s) -- proceeding "
                f"to collection as normal, not failing the run."
            )
            try:
                STOP_EARLY_SENTINEL.unlink()
            except FileNotFoundError:
                pass
            return elapsed
        step = min(poll_interval, requested_secs - elapsed)
        time.sleep(step)
        elapsed += step
    return elapsed


def stage_job_offline(
    sample_path: Path,
    sha: str,
    obs_secs: int,
    sample_filename: str,
    extra: dict = None,
    tools: list = None,
    orchestrator: Path = None,
    telemetry: Path = None,
    sysmon_config: Path = None,
) -> list:
    """virt-copy-in the sample plus a job.json describing it into VM_DISK,
    while the domain is stopped and nothing else has the disk open.

    #490: this offline staging step, not a live SMB `put`, is what removes
    sample injection from the set of things a live authenticated channel
    does during a run. C:\\Analysis\\Logs and C:\\Analysis\\Inbox (#956 --
    was C:\\Analysis\\Samples, same "\\SAMPLE" tell #956 fixed for the SMB
    share below) already exist in the golden image itself (created by
    packer/scripts/11-detonation-orchestrator.ps1), so every fresh CoW
    clone inherits them -- no mkdir step needed here.
    """
    job = {
        "version": 2,
        "kind": "sample",
        "sha256": sha,
        "sample_filename": sample_filename,
        "observation_secs": obs_secs,
    }
    job.update(extra or {})
    with tempfile.TemporaryDirectory() as tmp:
        job_path = Path(tmp) / "job.json"
        job_path.write_text(json.dumps(job))
        staged_sample = Path(tmp) / sample_filename
        shutil.copyfile(sample_path, staged_sample)

        ntfsfix_disk(VM_DISK)
        subprocess.run(
            [VIRT_COPY_IN_PATH, "-a", str(VM_DISK), str(job_path), "/Analysis"],
            check=True,
            capture_output=True,
            text=True,
            timeout=120,
        )
        subprocess.run(
            [VIRT_COPY_IN_PATH, "-a", str(VM_DISK), str(staged_sample), "/Analysis/Inbox"],
            check=True,
            capture_output=True,
            text=True,
            timeout=120,
        )
        # #4338: the version 3 orchestrator (control keys, automation profile)
        # replaces the golden image's in this run's overlay only.
        if orchestrator:
            staged_orch = Path(tmp) / "orchestrator.ps1"
            staged_orch.write_bytes(
                b"\xef\xbb\xbf" + orchestrator.read_bytes().lstrip(b"\xef\xbb\xbf")
            )
            subprocess.run(
                [VIRT_COPY_IN_PATH, "-a", str(VM_DISK), str(staged_orch), "/Analysis"],
                check=True,
                capture_output=True,
                text=True,
                timeout=120,
            )
        # #4370: the live telemetry collector's source; the orchestrator compiles it.
        if telemetry:
            staged_tlm = Path(tmp) / "telemetry.cs"
            shutil.copyfile(telemetry, staged_tlm)
            subprocess.run(
                [VIRT_COPY_IN_PATH, "-a", str(VM_DISK), str(staged_tlm), "/Analysis"],
                check=True,
                capture_output=True,
                text=True,
                timeout=120,
            )
        # #4370 (full capture): the run's Sysmon configuration; the orchestrator applies it before the sample.
        if sysmon_config:
            staged_cfg = Path(tmp) / sysmon_config.name
            shutil.copyfile(sysmon_config, staged_cfg)
            subprocess.run(
                [VIRT_COPY_IN_PATH, "-a", str(VM_DISK), str(staged_cfg), "/Analysis"],
                check=True,
                capture_output=True,
                text=True,
                timeout=120,
            )
        # #4223: the run's tools collection, in C:\Analysis\Tools before boot.
        staged_tools = []
        if tools:
            tools_dir = Path(tmp) / "Tools"
            tools_dir.mkdir()
            staged_tools = winsbx.stage_tools(tools, tools_dir)
            # virt-copy-in of the directory creates C:\Analysis\Tools with its files.
            subprocess.run(
                [VIRT_COPY_IN_PATH, "-a", str(VM_DISK), str(tools_dir), "/Analysis"],
                check=True,
                capture_output=True,
                text=True,
                timeout=300,
            )
    log.info(
        f"Staged job.json + {sample_filename} into {VM_DISK} (offline); tools: {len(staged_tools)}"
    )
    return staged_tools


def wait_for_domain_shutoff(obs_secs: int, buffer_secs: int) -> bool:
    """Poll `virsh domstate` (libvirt itself -- not a call into the guest)
    until the domain shuts itself off, up to `obs_secs + buffer_secs`.

    This is the watchdog #490's own issue text flags as the open problem:
    with no live channel to ask the guest anything, a clean self-initiated
    Stop-Computer within the deadline is the ONLY signal "the run genuinely
    completed" -- anything else (still running past the deadline) gets
    force-killed and is flagged as a timeout rather than silently producing
    an empty-looking result. Along the way, at approximately the point the
    guest's own observation window should have elapsed, take a best-effort
    memory dump -- the same virsh-level capture capture_memory_dump()
    always did, still available with no live channel since it's virsh, not
    WinRM.

    Returns True if the domain shut itself down cleanly, False if it had to
    be force-killed.
    """
    deadline = time.time() + obs_secs + buffer_secs
    dumped = False
    dump_at = time.time() + obs_secs
    poll_interval = 5
    while time.time() < deadline:
        state = virsh(["domstate", VM_DOMAIN])
        if "shut off" in state:
            log.info("Domain self-shutdown -- run completed")
            return True
        if MEMORY_DUMP and not dumped and time.time() >= dump_at:
            dumped = True
            capture_memory_dump(_CURRENT_OUT_DIR[0])
        time.sleep(poll_interval)

    log.error(
        f"Domain still running {obs_secs + buffer_secs}s after boot -- "
        f"treating as hung and force-killing (watchdog timeout)"
    )
    subprocess.run(
        [VIRSH_PATH, "--connect", LIBVIRT_URI, "destroy", VM_DOMAIN], capture_output=True, text=True
    )
    return False


def collect_artifacts_offline(out_dir: Path):
    """virt-copy-out C:\\Analysis\\Logs back to the host, offline, once the
    domain is off (cleanly or via the watchdog).

    Whole-directory copy rather than an explicit per-file allowlist (the
    legacy collect_artifacts()'s approach, one smbclient `get` per file):
    the in-guest orchestrator already writes everything worth having under
    Logs\\, including orchestrator.log itself -- valuable specifically on a
    watchdog-timeout result, where it shows exactly which step the guest
    was on when it got force-killed. An allowlist would silently drop that
    diagnostic file along with anything else not anticipated in advance.
    """
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(
            [VIRT_COPY_OUT_PATH, "-a", str(VM_DISK), "/Analysis/Logs", tmp],
            check=True,
            capture_output=True,
            text=True,
            timeout=300,
        )
        copied = Path(tmp) / "Logs"
        if copied.is_dir() and not copied.is_symlink():
            # #3980: the tree is the guest's; never follow a link out of it.
            stats = winsbx.safe_copy_tree(copied, out_dir)
            log.info(f"guest logs copied without following links: {stats}")
    log.info(f"Artifacts collected (offline) to {out_dir}")


def start_gateway_services(out_dir: Path):
    """#510: bring up the host-side bridge sniffers (Zeek/Suricata/tcpdump)
    pointed at this run's own out_dir, so their logs/pcap land directly
    where generate_report.py and export_result.py already expect to find
    them (run_dir/zeek_logs/, run_dir/network.pcap, run_dir/suricata_alerts.json)
    instead of colliding in docker-compose.sandbox.yml's static default.

    Best-effort: a sniffer failing to start must not abort a detonation --
    the guest still runs and in-guest FakeNet-NG/Sysmon still capture
    plenty. Logged loudly instead, since a silent gap here is exactly what
    made this issue (#510) invisible for as long as it was.
    """
    if not GATEWAY_ENABLED:
        log.info("Gateway sniffers disabled (SANDBOX_GATEWAY_DISABLED=1), skipping")
        return
    if not GATEWAY_COMPOSE.exists():
        log.error(f"Gateway compose file not found: {GATEWAY_COMPOSE}, skipping sniffers")
        return
    env = os.environ.copy()
    env["SANDBOX_RESULTS_DIR"] = str(out_dir)
    result = subprocess.run(
        ["docker", "compose", "-f", str(GATEWAY_COMPOSE), "up", "-d", *GATEWAY_SERVICES],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
    )
    if result.returncode != 0:
        log.error(
            f"Gateway sniffers failed to start: {result.stderr.strip()} -- "
            f"continuing without host-side network capture for this run"
        )
    else:
        log.info(f"Gateway sniffers ({', '.join(GATEWAY_SERVICES)}) up, capturing into {out_dir}")


def stop_gateway_services(out_dir: Path):
    """Stop and remove the sniffer containers so their pcap/log files are
    flushed and complete before post_process() reads them, and so the next
    run's `up -d` doesn't collide with a still-running or stopped-but-
    present container of the same name."""
    if not GATEWAY_ENABLED or not GATEWAY_COMPOSE.exists():
        return
    env = os.environ.copy()
    env["SANDBOX_RESULTS_DIR"] = str(out_dir)
    subprocess.run(
        ["docker", "compose", "-f", str(GATEWAY_COMPOSE), "rm", "-f", "-s", *GATEWAY_SERVICES],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
    )
    log.info("Gateway sniffers stopped")


# Set once per detonate_inguest() call so wait_for_domain_shutoff()'s
# best-effort mid-run memory dump can reach the current run's out_dir
# without threading it through every function on the call stack for a
# single optional step.
_CURRENT_OUT_DIR = [None]


def select_image(image: str):
    """#4227: point the module at one guest image's domain, golden and overlay."""
    global VM_DOMAIN, GOLDEN_IMAGE, VM_DISK, REGISTRY_BASELINE_DIR
    domain, golden = winsbx.IMAGES[image]
    VM_DOMAIN = domain
    GOLDEN_IMAGE = winsbx.GOLDEN_DIR / golden
    VM_DISK = winsbx.VMS_DIR / f"{domain}.qcow2"
    REGISTRY_BASELINE_DIR = GOLDEN_IMAGE.with_suffix(GOLDEN_IMAGE.suffix + ".registry-baseline")


def reset_overlay():
    """Destroy the domain and replace its overlay with a fresh, empty one."""
    subprocess.run(
        [VIRSH_PATH, "--connect", LIBVIRT_URI, "destroy", VM_DOMAIN], capture_output=True, text=True
    )
    if VM_DISK.exists():
        VM_DISK.unlink()
    if GOLDEN_IMAGE.exists():
        subprocess.run(
            [
                "qemu-img",
                "create",
                "-f",
                "qcow2",
                "-F",
                "qcow2",
                "-b",
                str(GOLDEN_IMAGE),
                str(VM_DISK),
            ],
            check=True,
            capture_output=True,
            text=True,
        )


def _write_json(path: Path, data) -> None:
    path.write_text(json.dumps(data, indent=2) + "\n")


def detonate_inguest(
    sample_path: Path,
    sha: str,
    out: Path,
    options: dict = None,
    job: str = "",
    capture_name: str = "",
    probe: bool = False,
    allow_unproven: bool = False,
):
    """#490's default path: stage offline, boot, watch libvirt for the
    self-shutdown, collect offline. #4227 adds the run options, the network
    mode (netgw.py profile windows), the host capture, screenshots and the
    Sysmon-derived behaviour. No WinRM anywhere in this path."""
    options = options or winsbx.normalize_options({})
    options.setdefault("control_mode", "automatic")
    options.setdefault("extend_max_seconds", 0)
    options.setdefault("idle_fallback_seconds", 120)
    options.setdefault("automation", None)
    if not GOLDEN_IMAGE.exists():
        raise RuntimeError(
            f"guest image {options['guest_image']}: golden image {GOLDEN_IMAGE} is not built"
        )
    _CURRENT_OUT_DIR[0] = out
    obs = int(options["duration_seconds"])
    target = options.get("target") or {"kind": "file"}
    url_run = target.get("kind") == "url" and not probe
    # #4338: a manual or hybrid run observes up to its cap (the session plus
    # the most time the analyst may add, after boot) and ends on the host's
    # stop key (live_control.py); the session clock is this host's.
    controlled = options["control_mode"] in ("manual", "hybrid") and not probe
    staged_obs = (
        obs + int(options["extend_max_seconds"]) + winsbx.BOOT_ALLOWANCE_SECONDS
        if controlled
        else obs
    )
    # #4370: the automation's reboot costs a shutdown, a boot and a logon; the
    # observation gets that time back so the second boot is watched too.
    reboot = bool((options.get("automation") or {}).get("reboot")) and not probe
    if reboot:
        staged_obs += winsbx.REBOOT_ALLOWANCE_SECONDS
    # #4338: every sample run gets the version 3 orchestrator. The golden
    # image's version 2 runs its dialog clicker in a PowerShell job, whose UI
    # Automation root showed three nameless windows: it never answered a
    # dialog. Version 3's clicker walks the windows with Win32 (measured: it
    # clicked a test installer through Next, I Agree, Install, Finish).
    v3 = not probe and winsbx.GUEST_ORCHESTRATOR.is_file()
    # #4370: the live telemetry channel, when the domain has the port and the
    # host side is installed (a domain defined before #4370 runs without it).
    telemetry = telemetry_ready() if v3 else ""
    kind = "powershell" if (probe or url_run) else winsbx.detect_kind(sample_path)
    # #4221: a URL run's "sample" is the launcher the request handoff wrote.
    run_name = (
        "probe.ps1"
        if probe
        else (
            winsbx.LAUNCHER_NAME
            if url_run
            else winsbx.run_name_for(options, sha, kind, capture_name)
        )
    )
    argv = options.get("command_line_argv") or []
    extra = {
        "kind": "probe" if probe else "sample",
        "run_name": run_name,
        "start_location": options["start_location"],
        "command_line_args": argv if kind == "pe-exe" else [],
        "elevate": options["elevate"],
        # #4220: "live" hands mouse and keyboard to the analyst; the guest's own
        # automated interaction stays off so the two do not fight.
        "auto_confirm_uac": options["auto_confirm_uac"],
        "interactivity": "off" if options["interactivity"] == "live" else options["interactivity"],
        "network_mode": options["network_mode"],
    }
    if v3:
        extra["version"] = 3
        extra["automation"] = options.get("automation")
        # A controlled run's automation is the one the analyst hands back to.
        extra["live"] = {
            "control": controlled,
            "start_paused": options["control_mode"] == "manual",
            "settle_seconds": winsbx.URL_SETTLE_SECONDS if url_run else 0,
        }
        if options.get("automation") and options["interactivity"] != "live":
            extra["interactivity"] = "automated"
        if telemetry:
            extra["telemetry"] = {
                "enabled": True,
                "exe": winsbx.TELEMETRY_EXE,
                "port": winsbx.TELEMETRY_PORT,
            }
    # #4370 (full capture, 2026-12-05): every process, connection, file and registry
    # write, applied per run; the image keeps its own configuration on disk.
    sysmon = winsbx.sysmon_job() if v3 else None
    if sysmon:
        extra["sysmon"] = sysmon
    baseline = winsbx.baseline_path(options["guest_image"])
    applied = {
        "run_name": run_name,
        "detected_kind": kind,
        "command_line_applied": bool(argv) and kind == "pe-exe",
        "guest_image": options["guest_image"],
        "domain": VM_DOMAIN,
        "network_mode": options["network_mode"],
    }
    mode = options["network_mode"]
    real = mode in winsbx.REAL_NET_MODES
    if real and winsbx.netgw_killed():
        raise RuntimeError(
            "the sandbox kill switch is engaged; real-network runs are refused (netgw.py reset-kill)"
        )

    revert_to_golden(start=False)
    staged_tools = stage_job_offline(
        sample_path,
        sha,
        staged_obs,
        "probe.ps1" if probe else f"{sha[:16]}.bin",
        extra,
        tools=None if probe else (target.get("tools") or []),
        orchestrator=winsbx.GUEST_ORCHESTRATOR if v3 else None,
        telemetry=winsbx.GUEST_TELEMETRY if telemetry else None,
        sysmon_config=winsbx.SYSMON_CONFIG if sysmon else None,
    )
    applied["orchestrator"] = "v3" if v3 else "golden"
    applied["telemetry"] = bool(telemetry)
    applied["sysmon_config"] = (
        {"name": "full", "sha256": sysmon["sha256"]} if sysmon else {"name": "image"}
    )
    applied["baseline"] = baseline.name if baseline else ""
    applied["reboot"] = reboot
    applied["control_mode"] = options["control_mode"]
    applied["automation_profile"] = (options.get("automation") or {}).get("name", "")
    gateway = False
    capture = shots = None
    recording = live = None
    guest_capture = control = None
    ids = None
    stop_stats = None
    pump = None
    tap = ""
    completed = False
    try:
        if mode == "isolated":
            winsbx.ensure_isolated_gateway()
        else:
            winsbx.netgw_up(
                options,
                job or f"windows-{sha[:12]}",
                out,
                cap_seconds=min(900, obs + 300),
                allow_unproven=allow_unproven,
            )
            gateway = True
        capture = winsbx.Capture(out, real)
        # #4369: Suricata loads its rules while the guest boots; it reads guest.pcap
        # (the tap capture below) and has no network of its own.
        ids = winsbx.Ids(out, out / "guest.pcap", job or f"windows-{sha[:12]}")
        shots = winsbx.Screenshots(VM_DOMAIN, out)
        start_domain(VM_DOMAIN)
        if telemetry:
            pump = start_telemetry_pump(
                telemetry,
                out,
                staged_obs + WATCHDOG_BUFFER_SECS + 120,
                sample_name="" if probe else run_name,
                launcher=url_run,
                baseline=baseline,
            )
        tap = winsbx.guest_tap(VM_DOMAIN)
        capture.snapshot("running")
        shots.start()
        # #4369: the tap's full frames whenever Suricata reads them, not only for live video.
        if ids.proc or (options.get("live_video") and not probe):
            guest_capture = winsbx.GuestCapture(out, tap)
        if options.get("live_video") and not probe:
            recording, live, control = start_live(
                options,
                job or f"windows-{sha[:12]}",
                staged_obs,
                out=out,
                feeds=live_feeds(out, options, guest_capture, url_run, bool(pump), ids.eve),
                reboot_allowance=winsbx.REBOOT_ALLOWANCE_SECONDS if reboot else 0,
            )
            # #4338 add. 2: the guest's CPU and memory over the run, for the replay.
            stop_stats = winsbx.start_stats_log(VM_DOMAIN, out / "stats.jsonl")
        log.info(
            f"{VM_DOMAIN} booted with job staged ({mode}); observing for up to {staged_obs + WATCHDOG_BUFFER_SECS}s"
        )
        completed = wait_for_domain_shutoff(staged_obs, WATCHDOG_BUFFER_SECS)
    finally:
        if stop_stats:
            stop_stats()
        if control:
            control.terminate()
            try:
                control.wait(timeout=20)
            except subprocess.TimeoutExpired:
                control.kill()
        if live:
            live.clear_active("windows-sandbox", options.get("run_id", ""))
        subprocess.run(
            [VIRSH_PATH, "--connect", LIBVIRT_URI, "destroy", VM_DOMAIN],
            capture_output=True,
            text=True,
        )
        if pump:
            stop_process(pump)
        recording_facts = recording.stop() if recording else None
        if shots:
            shots.stop()
        if capture:
            capture.stop()
        if guest_capture:
            guest_capture.stop()
        if gateway:
            winsbx.netgw_down(out)
        # #4369: after the capture has stopped, so Suricata reads all of it.
        if ids:
            ids_record = ids.stop()
            log.info(
                f"ids: {ids_record.get('status')} ({ids_record.get('mode', '')}), {ids_record.get('alerts_total', 0)} alert(s), "
                f"start overhead {ids_record.get('start_overhead_ms')} ms, rules ready after {ids_record.get('ready_seconds')} s"
            )

    meta = json.loads((out / "metadata.json").read_text())
    meta["run_status"] = "completed" if completed else "watchdog_timeout"
    # #4522: what the guest opened (a document runs in its app, not as a
    # program); export_result.py classifies the result from it.
    meta["kind"] = "url" if url_run else kind
    (out / "metadata.json").write_text(json.dumps(meta, indent=2))

    collect_artifacts_offline(out)
    # #4221: what the browser saw, and the files it saved (kept as payloads,
    # read off the stopped guest's disk, never run on the host).
    browser = downloads = None
    if url_run:
        browser = winsbx.browser_data(out, target, options["browser"])
        try:
            wanted = set(winsbx.csv_lines(out / "browser" / "downloads.txt", winsbx.MAX_DOWNLOADS))
            downloads = winsbx.collect_downloads(VM_DISK, job, wanted)
        except Exception:
            log.error("collecting the browser downloads failed", exc_info=True)
            downloads = []
    egress = capture.summary(tap, real) if capture else {}
    _write_json(out / "egress-summary.json", egress)
    flows = winsbx.pcap_flows(capture.pcap) if capture else {}
    events = winsbx.read_sysmon(out / "sysmon-events.jsonl")
    # #4400: every export event's origin (the sample's tree, tooling, the image's
    # baseline, the rest), the same Scope the live pump used.
    export_feed = scoped_export(events, "" if probe else run_name, url_run, baseline)
    behaviour = winsbx.behaviour_from_sysmon(
        events,
        run_name,
        [e.get("origin", "") for e in export_feed] if export_feed is not None else None,
    )
    telemetry_facts, live_tlm = telemetry_summary(out, events, bool(telemetry), bool(pump))
    telemetry_facts["volume"] = sysmon_volume(events, out)
    screenshots = (
        winsbx.export_screenshots(shots, ARTIFACT_DIR, job)
        if (shots and job and not probe)
        else {"count": 0, "file": "", "frames": []}
    )
    if (
        capture
        and not probe
        and capture.pcap.exists()
        and 0 < capture.pcap.stat().st_size <= 256 * 1024 * 1024
    ):
        dest = ARTIFACT_DIR / f"{job}.host.pcap"
        shutil.copyfile(capture.pcap, dest)
        dest.chmod(0o640)
    # #4338: the guest tap's full frames, the run's PCAP download.
    if (
        guest_capture
        and job
        and guest_capture.pcap.exists()
        and 0 < guest_capture.pcap.stat().st_size <= 512 * 1024 * 1024
    ):
        dest = ARTIFACT_DIR / f"{job}.guest.pcap"
        shutil.copyfile(guest_capture.pcap, dest)
        dest.chmod(0o640)
    actions = read_actions(out / "actions.jsonl") + winsbx.interaction_actions(
        out / "interaction.log"
    )
    # #4338 addendum 2: the run as its workspace replays it (feed + streams
    # beside the recording), and a URL run's web-page analysis.
    replay = webpages = None
    if guest_capture and job and not probe and options.get("live_video"):
        feeds = live_feeds(out, options, guest_capture, url_run, bool(pump), ids.eve if ids else "")
        feeds.pop("stats_domain", None)
        feeds["pcap"] = str(guest_capture.pcap)
        feeds["stats_log"] = str(out / "stats.jsonl")
        started = (recording_facts or {}).get("started_at", "")
        try:
            published = (
                datetime.strptime(started, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC).timestamp()
                if started
                else time.time()
            )
        except ValueError:
            published = time.time()
        replay = winsbx.record_replay(
            {
                "version": 1,
                "route": "windows-sandbox",
                "run_id": options.get("run_id", ""),
                "job": job,
                "interactive": controlled,
                "published_at": published,
                "ends_by": 0,
                "feeds": feeds,
                "control": {"control_mode": options["control_mode"]},
            },
            ARTIFACT_DIR,
            job,
            extra=replay_extra(events, live_tlm, behaviour, export_feed),
        )
    if url_run and job and not probe:
        webpages = winsbx.web_page_analysis(out, ARTIFACT_DIR, job, target, browser, screenshots)
    netgw_summary = None
    verdict = out / "netgw" / "egress-verdict.json"
    if verdict.exists():
        try:
            netgw_summary = {
                "mode": mode,
                "tls_intercept": options["tls_intercept"],
                "tor_exit_country": options["tor_exit_country"],
                "egress": json.loads(verdict.read_text()[:1_000_000]),
            }
            counters = out / "netgw" / "guard-counters.json"
            if counters.exists():
                netgw_summary["guard"] = json.loads(counters.read_text()[:1_000_000])
        except ValueError:
            pass
        if netgw_summary is not None and (mode == "mitm" or options.get("tls_intercept")):
            netgw_summary["mitm"] = winsbx.mitm_summary(
                out / "netgw" / "mitm", ARTIFACT_DIR, job, probe
            )
    ssl_keys = winsbx.export_ssl_keys(out, ARTIFACT_DIR, job, mode, bool(target.get("url")), probe)
    _write_json(
        out / "extra.json",
        {
            "job": job,
            "guest_image": options["guest_image"],
            "network": mode,
            "run_options": {
                "requested": {k: v for k, v in options.items() if k != "command_line_argv"},
                "applied": {"applied": applied},
            },
            # dash#612 item 19: every mode; null when no key was written.
            "ssl_keys": ssl_keys,
            "process_tree": behaviour["process_tree"],
            "files_written": behaviour["files_written"],
            "registry_changes": behaviour["registry_changes"],
            "sample_process_found": behaviour["sample_process_found"],
            # #4400: techniques and tags from the sample's own tree, and how the events split by origin.
            "behaviour": behaviour["behaviour"],
            "network_summary": {
                "packets": flows.get("packets", 0),
                "bytes": flows.get("bytes", 0),
                "protocols": flows.get("protocols", {}),
                "connections": flows.get("connections", []),
                "remote_ips": flows.get("remote_ips", []),
                "dns_queries": list(
                    dict.fromkeys(flows.get("dns_queries", []) + behaviour["sysmon_dns"])
                )[: winsbx.MAX_LIST],
                "events": behaviour["sysmon_connections"],
                "off_bridge_packets": egress.get("off_bridge_packets", -1),
                "by_interface": egress.get("by_interface", {}),
            },
            "netgw": netgw_summary,
            "screenshots": screenshots,
            "recording": recording_facts,
            "route": target.get("route") or "windows-sandbox",
            "run_id": options.get("run_id", ""),
            "target": {"kind": "url", "url": target["url"], "mode": target["mode"]}
            if url_run
            else {"kind": "file"},
            "browser": browser,
            "downloads": downloads,
            "tools": staged_tools,
            "processes_before": winsbx.csv_lines(out / "processes_before.csv"),
            "processes_after": winsbx.csv_lines(out / "processes_after.csv"),
            "sockets_before": winsbx.csv_lines(out / "sockets_before.txt"),
            "sockets_after": winsbx.csv_lines(out / "sockets_after.txt"),
            "orchestrator_log": "\n".join(winsbx.csv_lines(out / "orchestrator.log", 400)),
            # #4338: analyst and automation actions, and the guest's full-frame capture.
            "actions": actions,
            "control_mode": options["control_mode"],
            "automation_profile": options.get("automation"),
            "pcap": {"file": f"{job}.guest.pcap"}
            if (guest_capture and job and (ARTIFACT_DIR / f"{job}.guest.pcap").exists())
            else None,
            "replay": replay,
            "webpages": webpages,
            # #4370: the live telemetry channel: what arrived live, per boot, what it
            # missed against the end-of-run Sysmon export, and the host parser's drops.
            "telemetry": telemetry_facts,
        },
    )
    if not probe:
        # The Browser-only check is the light run: no registry baseline diff.
        if target.get("route") != "browser-check":
            try:
                diff_registry_against_baseline(out)
            except Exception:
                log.error("Registry baseline diff failed; continuing without it", exc_info=True)
        post_process(out, None if url_run else sample_path)

    if not completed:
        raise RuntimeError(
            f"Watchdog timeout: domain did not self-shutdown within "
            f"{obs + WATCHDOG_BUFFER_SECS}s. Partial artifacts (if any) "
            f"were still collected from {out}."
        )


def read_actions(path: Path, limit: int = 500) -> list:
    """#4338: the run's action log (live_control.py), for extra.json."""
    out = []
    for line in winsbx.csv_lines(path, limit):
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict) and isinstance(entry.get("action"), str):
            out.append(
                {k: entry[k] for k in ("seq", "t", "actor", "by", "action", "detail") if k in entry}
            )
    return out


def telemetry_ready() -> str:
    """#4370: the path of guest_telemetry.py when this run can have the live
    telemetry channel (the collector source, the host side, and a domain whose
    COM1 is bound to the telemetry socket); '' otherwise, with the reason logged."""
    if os.environ.get("WINDOWS_SANDBOX_TELEMETRY", "1") == "0":
        log.info("telemetry: switched off (WINDOWS_SANDBOX_TELEMETRY=0)")
        return ""
    if not winsbx.GUEST_TELEMETRY.is_file():
        log.info("telemetry: the collector source is not installed")
        return ""
    modules = winsbx.live_modules()
    if not modules:
        log.info("telemetry: the live view (sandbox/live) is not installed")
        return ""
    pump_py = Path(modules[0].__file__).with_name("guest_telemetry.py")
    if not pump_py.is_file():
        log.info("telemetry: guest_telemetry.py is not installed")
        return ""
    try:
        xml = virsh(["dumpxml", VM_DOMAIN])
    except RuntimeError as exc:
        log.info(f"telemetry: cannot read the domain ({exc})")
        return ""
    if not winsbx.domain_has_telemetry(xml, VM_DOMAIN):
        log.info(
            f"telemetry: {VM_DOMAIN} has no telemetry port (re-render it with render-domain.py); running without the live channel"
        )
        return ""
    return str(pump_py)


def start_telemetry_pump(
    pump_py: str,
    out: Path,
    seconds: int,
    sample_name: str = "",
    launcher: bool = False,
    baseline: Path | None = None,
):
    """#4370: the host side of the guest's serial line, for the run's length.
    #4400: it knows the sample's name (a URL run: the launcher's) and the image's
    baseline, so each live event carries its origin."""
    argv = [
        "python3",
        "-I",
        pump_py,
        "pump",
        "--socket",
        str(winsbx.telemetry_socket(VM_DOMAIN)),
        "--out",
        str(out / "telemetry.jsonl"),
        "--stats",
        str(out / "telemetry-stats.json"),
        "--seconds",
        str(min(seconds, 6 * 3600)),
    ]
    if sample_name:
        argv += ["--sample-name", sample_name] + (["--launcher"] if launcher else [])
    if baseline:
        argv += ["--baseline", str(baseline)]
    try:
        return subprocess.Popen(
            argv, stdout=subprocess.DEVNULL, stderr=open(out / "telemetry-pump.log", "w")
        )
    except Exception:
        log.error(
            "the telemetry pump did not start; the run goes on without the live channel",
            exc_info=True,
        )
        return None


def stop_process(proc) -> None:
    proc.terminate()
    try:
        proc.wait(timeout=20)
    except subprocess.TimeoutExpired:
        proc.kill()


def _telemetry_module():
    modules = winsbx.live_modules()
    if not modules:
        return None
    try:
        import guest_telemetry

        return guest_telemetry
    except ImportError:
        return None


def telemetry_summary(out: Path, sysmon: list, enabled: bool, pumped: bool):
    """#4370: (extra.json `telemetry`, the live events) after the run."""
    if not enabled:
        return {
            "enabled": False,
            "reason": "no telemetry port on this domain, or the host side is not installed",
        }, []
    tlm = _telemetry_module()
    if not tlm or not pumped:
        return {"enabled": True, "delivered": False, "reason": "the host pump did not run"}, []
    live = tlm.read_live(out / "telemetry.jsonl")
    try:
        stats = json.loads((out / "telemetry-stats.json").read_text()[:1_000_000])
    except (OSError, ValueError):
        stats = {}
    check = tlm.crosscheck(live, sysmon, stats)
    boots = [
        {"boot": e.get("boot"), "at": e.get("t"), "since": e.get("since")}
        for e in live
        if e.get("k") == "boot"
    ][:20]
    resumed = [
        line
        for line in winsbx.csv_lines(out / "orchestrator.log", 4000)
        if " RESUME " in line or " reboot" in line
    ][:20]
    collector = "\n".join(winsbx.csv_lines(out / "telemetry.log", 200))
    return {
        "enabled": True,
        "delivered": check["live_events"] > 0,
        "port": winsbx.TELEMETRY_PORT,
        "boots": boots,
        "orchestrator_boot_lines": resumed,
        "crosscheck": check,
        "collector_log": collector,
    }, live


def replay_extra(sysmon: list, live: list, behaviour: dict, feed: list | None = None) -> list:
    """#4370: what the replay adds from the end-of-run export: with the live
    channel, only the events it missed; without it, the Sysmon tree as before."""
    tlm = _telemetry_module()
    if tlm and live and any(isinstance(e.get("rid"), int) for e in live):
        return tlm.gap_events(sysmon, live, feed=feed)
    return winsbx.sysmon_events(behaviour["process_tree"], behaviour["files_written"])


def scoped_export(events: list, sample_name: str, url_run: bool, baseline: Path | None):
    """#4400: the export as feed events with their origin (guest_telemetry.Scope),
    aligned with `events`; None without the live modules."""
    tlm = _telemetry_module()
    if not tlm or not hasattr(tlm, "Scope"):
        return None
    scope = tlm.Scope(sample_name, url_run, tlm.load_baseline(baseline) if baseline else None)
    return tlm.export_feed(events, scope)


def sysmon_volume(events: list, out: Path) -> dict:
    """#4370 (full capture): how many Sysmon events the run logged, by kind, and the export's size."""
    by_id: dict = {}
    for e in events:
        key = str(e.get("id"))
        by_id[key] = by_id.get(key, 0) + 1
    sizes = {}
    for name in ("sysmon-events.jsonl", "sysmon.evtx", "telemetry.jsonl"):
        try:
            sizes[name] = (out / name).stat().st_size
        except OSError:
            sizes[name] = -1
    return {
        "events": len(events),
        "by_event_id": dict(sorted(by_id.items(), key=lambda kv: -kv[1])),
        "bytes": sizes,
    }


def live_feeds(
    out: Path, options: dict, guest_capture, url_run: bool, telemetry: bool = False, eve: str = ""
) -> dict:
    """#4338: the files live_feed.py reads while this run is live. #4369: `eve`,
    the run's Suricata log, when Suricata reads the tap capture."""
    feeds = {
        "actions": str(out / "actions.jsonl"),
        "stats_domain": VM_DOMAIN,
        "guest_net": "10.10.10.",
    }
    if eve:
        feeds["eve"] = eve
    if telemetry:
        feeds["telemetry"] = str(out / "telemetry.jsonl")
    if guest_capture and guest_capture.proc:
        feeds["pcap"] = str(guest_capture.pcap)
    if options["network_mode"] == "mitm" or options.get("tls_intercept"):
        feeds["mitm"] = str(out / "netgw" / "mitm" / "flows.jsonl")
    if url_run:
        feeds["browser_dir"] = str(out / "browser")
    return feeds


def start_live(
    options: dict,
    job: str,
    obs: int,
    out: Path = None,
    feeds: dict = None,
    reboot_allowance: int = 0,
):
    """#4220: record the guest screen into the export directory and, when the
    run has its Workbench id, publish it to the live view bridge. #4338: with
    the run's live sources and control facts, and live_control.py beside it.
    Returns (recorder or None, live_common or None, control process or None);
    never raises into the run."""
    modules = winsbx.live_modules()
    if not modules:
        log.error(
            "live video requested but the live view is not installed (sandbox/live/install-live.sh); running without it"
        )
        return None, None, None
    live_common, recorder = modules
    recording = None
    try:
        recording = recorder.Recorder(
            VM_DOMAIN,
            ARTIFACT_DIR / f"{job}.screen.webm",
            fps=float(os.environ.get("SANDBOX_RECORDING_FPS", "1")),
            max_seconds=obs + 300,
            expires_at=options.get("recording_expires_at", ""),
            job=job,
            run_id=options.get("run_id", ""),
        ).start()
        if recording.error:
            log.error(f"screen recording did not start: {recording.error}")
    except Exception:
        log.error("screen recording did not start", exc_info=True)
        recording = None
    live = control = None
    if options.get("run_id"):
        facts = {
            "control_mode": options["control_mode"],
            "duration": int(options["duration_seconds"]),
            "extend_max": int(options["extend_max_seconds"]),
            "idle_fallback": int(options["idle_fallback_seconds"]),
            "boot_allowance": winsbx.BOOT_ALLOWANCE_SECONDS,
            # #4431: the automation's reboot, which the observation already includes.
            "reboot_allowance": int(reboot_allowance),
            "started": int(time.time()),
        }
        try:
            live_common.publish_active(
                "windows-sandbox",
                run_id=options["run_id"],
                job=job,
                interactive=options["interactivity"] == "live",
                vnc={"kind": "libvirt", "domain": VM_DOMAIN},
                ends_by=time.time() + obs + WATCHDOG_BUFFER_SECS,
                feeds=feeds,
                control=facts,
            )
            live = live_common
            log.info(
                f"live view published for {options['run_id']} ({options['interactivity']}, {options['control_mode']})"
            )
        except Exception:
            log.error("live view publish failed; the run goes on without it", exc_info=True)
        control_py = Path(live_common.__file__).with_name("live_control.py")
        if live and out is not None and control_py.is_file():
            try:
                control = subprocess.Popen(
                    [
                        "python3",
                        "-I",
                        str(control_py),
                        "serve",
                        "--route",
                        "windows-sandbox",
                        "--run-id",
                        options["run_id"],
                        "--domain",
                        VM_DOMAIN,
                        "--control-mode",
                        options["control_mode"],
                        "--duration",
                        str(facts["duration"]),
                        "--extend-max",
                        str(facts["extend_max"]),
                        "--idle-fallback",
                        str(facts["idle_fallback"]),
                        "--boot-allowance",
                        str(facts["boot_allowance"]),
                        "--reboot-allowance",
                        str(facts["reboot_allowance"]),
                        "--actions",
                        str(out / "actions.jsonl"),
                    ],
                    stdout=subprocess.DEVNULL,
                    stderr=open(out / "live-control.log", "w"),
                )
            except Exception:
                log.error("live control did not start; the run goes on without it", exc_info=True)
    else:
        log.info("live video: no Workbench run id in the request; recording only")
    return recording, live, control


def _mark_legacy_winrm_status(out: Path, run_status: str, detail: str = "") -> None:
    """Stamp metadata.json with a truthful run_status for the legacy WinRM
    path (#2775). detonate_inguest() has always done the equivalent for its
    own path (meta['run_status'] = 'completed'/'watchdog_timeout' just
    before post_process()); this path never did, so export_result.py's
    write_result() had nothing to read and defaulted every legacy run --
    success or failure -- to a hardcoded 'completed'."""
    try:
        meta = json.loads((out / "metadata.json").read_text())
    except (OSError, ValueError):
        # #2775 review: writing back a dict holding only run_status would
        # discard sha256/filename/detonated_at/observation_secs -- and sha256
        # is the dashboard's key for the whole document. Seed it from the out
        # dir, which detonate() names after the sha (the same fallback
        # export_result.build_result() already makes), and say so loudly
        # rather than swallowing the read failure.
        log.error(
            "metadata.json unreadable; stamping run_status onto a "
            "minimal replacement seeded from the out dir name",
            exc_info=True,
        )
        meta = {"sha256": out.name}
    if not isinstance(meta, dict):
        log.error("metadata.json is not an object; replacing it")
        meta = {"sha256": out.name}
    meta["run_status"] = run_status
    if detail:
        meta["run_status_detail"] = detail
    (out / "metadata.json").write_text(json.dumps(meta, indent=2))


def detonate_legacy_winrm(sample_path: Path, sha: str, out: Path):
    """Pre-#490 path: drive the whole sequence over a live WinRM channel to
    the running guest, sample injected/results pulled over SMB. Preserved
    behind WINDOWS_SANDBOX_LEGACY_WINRM=1 as a rollback path -- see this
    module's docstring.

    #2775: this used to call post_process() (the only thing that writes the
    dashboard-facing windows-<job>.json, see that function's #53 note) as
    its last step, after collect_artifacts(). Any exception raised earlier --
    wait_for_winrm() timing out, or #2252's delivery checks inside
    copy_sample_to_vm()/execute_sample()/collect_artifacts() raising -- aborted
    before post_process() ever ran, so a failed legacy run wrote NO result
    document at all, not even a false one. And a successful run's document
    hardcoded run_status: 'completed' regardless of what actually happened,
    because nothing here ever set meta['run_status'] the way
    detonate_inguest() does for its own path. Both are fixed the same way:
    every reachable exit -- success or failure -- stamps a truthful
    run_status and calls post_process() exactly once."""
    try:
        revert_to_golden()
        wait_for_winrm()
        vm_path = copy_sample_to_vm(sample_path, sha)
        start_fakenet()
        start_procmon()
        regshot_before()
        autoruns_before()

        execute_sample(vm_path)
        log.info(f"Observing for {OBS_SECS} seconds...")
        actual_secs = observe_with_early_stop(OBS_SECS)
        if actual_secs != OBS_SECS:
            meta = json.loads((out / "metadata.json").read_text())
            meta["observation_secs_actual"] = actual_secs
            meta["observation_cut_short"] = True
            (out / "metadata.json").write_text(json.dumps(meta, indent=2))

        capture_memory_dump(out)
        regshot_after()
        autoruns_after()
        stop_procmon()
        collect_artifacts(sha, out)
    except Exception as e:
        log.error("Legacy WinRM detonation failed before completion", exc_info=True)
        # Best-effort: pull whatever artifacts exist even from a partial run
        # (mirrors detonate_inguest()'s "collect offline no matter what"
        # behaviour) -- a second failure here must not swallow the first.
        try:
            collect_artifacts(sha, out)
        except Exception:
            log.error("Artifact collection after the failure also failed", exc_info=True)
        _mark_legacy_winrm_status(out, "legacy_winrm_failed", detail=str(e))
        post_process(out, sample_path)
        raise
    else:
        _mark_legacy_winrm_status(out, "completed")
        post_process(out, sample_path)


def failure_extra(options: dict) -> dict:
    """The extra.json keys a failed run's result needs to name its run (#4787)."""
    target = options.get("target") or {}
    url_run = target.get("kind") == "url"
    return {
        "route": target.get("route") or "windows-sandbox",
        "run_id": options.get("run_id", ""),
        "target": {"kind": "url", "url": target.get("url", ""), "mode": target.get("mode", "")}
        if url_run
        else {"kind": "file"},
    }


def detonate(
    sample_path: Path,
    results_dir: Path = None,
    options: dict = None,
    capture_name: str = "",
    probe: bool = False,
    allow_unproven: bool = False,
) -> Path:
    global ARTIFACT_DIR
    if not sample_path.exists() or sample_path.name == ".gitkeep":
        return None
    options = options or winsbx.normalize_options({})
    select_image(options["guest_image"])
    target = options.get("target") or {}
    # #4221: a URL run is keyed by its URL's hash, as the backend's run is.
    sha = target["sha256"] if target.get("kind") == "url" else sha256_of(sample_path)
    if target.get("kind") == "url":
        capture_name = target["url"][:512]
    if results_dir is not None:
        ARTIFACT_DIR = results_dir
    ARTIFACT_DIR.mkdir(parents=True, exist_ok=True)
    now = datetime.now(UTC)
    job = (
        f"windows-{now.strftime('%Y%m%dT%H%M%S')}-{sha[:12]}"
        if not probe
        else f"windows-probe-{now.strftime('%Y%m%dT%H%M%S')}"
    )
    # #4227: per-run artifacts live outside the results directory the importer
    # globs (*.json): only the result, its diagnostics and its exports go there.
    out = WORK_DIR / job
    mode = "legacy WinRM" if LEGACY_WINRM_MODE else "in-guest (#490)"
    log.info(
        f"=== Detonating: {sample_path} ({sha[:16]}...) [{mode}] image={options['guest_image']} network={options['network_mode']} job={job} ==="
    )

    out.mkdir(parents=True, exist_ok=True, mode=0o700)
    (out / "metadata.json").write_text(
        json.dumps(
            {
                "job": job,
                "sha256": sha,
                "filename": capture_name or sample_path.name,
                "detonated_at": now.isoformat(),
                "observation_secs": options["duration_seconds"],
                "guest_image": options["guest_image"],
            },
            indent=2,
        )
    )
    print(f"RESULT_DIR={out}", flush=True)

    failed = None
    try:
        if LEGACY_WINRM_MODE:
            detonate_legacy_winrm(sample_path, sha, out)
        else:
            detonate_inguest(
                sample_path, sha, out, options, job, capture_name, probe, allow_unproven
            )
    except Exception as e:
        # Recorded, then re-raised once the guest is back at the golden image.
        log.error("Detonation failed", exc_info=True)
        failed = e
        try:
            meta = json.loads((out / "metadata.json").read_text())
            if meta.get("run_status") not in (
                "completed",
                "watchdog_timeout",
                "legacy_winrm_failed",
            ):
                meta["run_status"] = "failed"
                meta["run_status_detail"] = str(e)[:500]
                (out / "metadata.json").write_text(json.dumps(meta, indent=2))
                # #4787: a run that failed before its result was assembled
                # (the guest never started) still names its workbench run, so
                # the backend fails that run at once with this reason instead
                # of waiting for a result that never comes.
                if not (out / "extra.json").exists():
                    (out / "extra.json").write_text(json.dumps(failure_extra(options)))
                if not probe:
                    post_process(out, sample_path)
        except Exception:
            log.error("could not record the failure", exc_info=True)
    finally:
        # The guest ran untrusted code: always throw the overlay away. The
        # domain stays off (#4227: no idle boot between runs).
        log.info("Resetting VM to golden image (cleanup)...")
        try:
            if LEGACY_WINRM_MODE:
                revert_to_golden(start=False)
            else:
                reset_overlay()
        except Exception as e:
            log.error(f"VM revert failed: {e}")

    if failed is not None:
        raise failed
    log.info(f"Run complete. Artifacts: {out}")
    return out


def main():
    parser = argparse.ArgumentParser(description="Windows Sandbox Orchestrator")
    parser.add_argument("--file-list", help="File with list of sample paths")
    parser.add_argument("--sample", help="Single sample path")
    parser.add_argument("--filter-type", help="Only process files in this subfolder (PE, ELF...)")
    parser.add_argument(
        "--results-dir",
        help="Where the flat result JSON and its exports go "
        "(default: $WINDOWS_SANDBOX_RESULTS_DIR)",
    )
    parser.add_argument(
        "--run-options", help="request marker (JSON body) or options JSON; empty = defaults (#4227)"
    )
    parser.add_argument(
        "--capture-name", default="", help="original file name of the capture, if known"
    )
    parser.add_argument(
        "--probe",
        help="benign PowerShell probe to run instead of a sample (verify-netgw.py Part B)",
    )
    parser.add_argument(
        "--allow-unproven",
        action="store_true",
        help="probe only: start a gateway whose proof is not written yet",
    )
    args = parser.parse_args()
    results_dir = Path(args.results_dir) if args.results_dir else ARTIFACT_DIR

    raw = {}
    if args.run_options:
        text = Path(args.run_options).read_text()[:65536]
        try:
            body = json.loads(text) if text.strip() else {}
        except ValueError:
            body = None
        if isinstance(body, dict) and "options" not in body and "version" not in body:
            raw = body
        else:
            raw = winsbx.parse_marker(text)
    default_s = int(os.environ.get("RUN_DURATION_WINDOWS_DEFAULT_SECONDS", "120"))
    max_s = int(os.environ.get("RUN_DURATION_WINDOWS_MAX_SECONDS", "600"))
    target = (
        winsbx.parse_marker_target(Path(args.run_options).read_text()[:65536])
        if args.run_options
        else {"kind": "file", "tools": []}
    )
    options = winsbx.normalize_options(raw, default_s, max_s, url_run=target["kind"] == "url")
    options["target"] = target
    if args.run_options:
        options.update(winsbx.parse_marker_meta(Path(args.run_options).read_text()[:65536]))
    if args.allow_unproven and not args.probe:
        parser.error("--allow-unproven is for --probe runs only")

    if args.probe:
        detonate(
            Path(args.probe), results_dir, options, probe=True, allow_unproven=args.allow_unproven
        )
        return 0

    paths = []
    if args.file_list:
        with open(args.file_list) as f:
            paths = [Path(ln.strip()) for ln in f if ln.strip()]
    elif args.sample:
        paths = [Path(args.sample)]
    else:
        parser.error("--sample, --file-list or --probe is required")

    if args.filter_type:
        paths = [p for p in paths if args.filter_type.upper() in p.parts]

    failures = 0
    for p in paths:
        try:
            detonate(p, results_dir, options, capture_name=args.capture_name)
        except Exception as e:
            log.error(f"Error: {p}: {e}", exc_info=True)
            failures += 1

    # The spool worker keys off this exit code: a non-zero status keeps the
    # request on disk for inspection rather than retiring it as complete.
    if failures:
        log.error(f"{failures} of {len(paths)} sample(s) failed to detonate")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
