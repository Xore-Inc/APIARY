#!/usr/bin/env python3
"""activate-sandbox.py: activate a Windows sandbox golden candidate on the exact
virtual hardware of its libvirt domain (#3018, #4182), the way
sandbox/cape/packer/activate-golden.py does it for CAPE, without an agent.

    sudo activate-sandbox.py --domain win11-sandbox --image CANDIDATE.qcow2 \
        --out ACTIVATED.qcow2 --log-dir DIR [--office]

Activation is bound to the hardware ID, so the guest boots from a throwaway
overlay with the domain's own QEMU command line (SMBIOS, UUID, disk serial and
model, NIC model and MAC, Secure Boot firmware, a copy of the domain's TPM and
NVRAM); only guest-invisible backends change. The NIC is QEMU user networking
with restrict=on and one guestfwd address piped to activation-proxy.py on the
host's loopback (the CAPE allow-list proxy: CONNECT :443 and plain GET/HEAD
only to Microsoft licensing hosts, everything logged, everything else 403).

There is no live channel into the guest (the sandbox image has no agent and no
WinRM): the activation script is staged offline as a "probe" job for the
in-guest orchestrator (11-detonation-orchestrator.ps1), which runs it at logon
and shuts the guest down. Its output comes back offline; the job, its logs and
the staged script are removed from the overlay before it becomes the image.

Windows: the installed key (an evaluation edition has none to install) is activated online
(slmgr /ato); the guest's `slmgr /dli` status (without the partial key line) is kept in the log. Office (--office): the
retail product key installed by the build is activated with ospp.vbs /act.
Output: ACTIVATED.qcow2 (+ .sha256, 0400) and, on stdout, `eval_expires_utc=` for an
evaluation edition or `licence=permanent channel=...` for a retail or volume key.
Never prints a product key (ospp /dstatus shows only the last five characters).
"""

import argparse
import importlib.util
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent
# libguestfs through libvirt cannot open a backing file under a root-only build
# area (the appliance runs as qemu); the direct backend runs as root.
os.environ.setdefault("LIBGUESTFS_BACKEND", "direct")
CAPE = next(
    p
    for p in (
        HERE / "activate-golden.py",
        HERE.parent.parent / "cape" / "packer" / "activate-golden.py",
    )
    if p.exists()
)
spec = importlib.util.spec_from_file_location("cape_activate", CAPE)
cape = importlib.util.module_from_spec(spec)
spec.loader.exec_module(cape)
PROXY = CAPE.parent / "activation-proxy.py"

ACTIVATE_PS1 = r"""
$ErrorActionPreference = "Continue"
# No hibernation / Fast Startup: a hibernated NTFS volume cannot be written
# offline, and the runner stages every job offline.
powercfg /h off
netsh winhttp set proxy proxy-server="__PROXY__" bypass-list="<local>" | Out-Null
try {
  for ($i = 1; $i -le 10; $i++) {
    $o = cscript //nologo "$env:SystemRoot\System32\slmgr.vbs" /ato | Out-String
    Write-Output "ATTEMPT $i $($o.Trim() -replace '\s+', ' ')"
    if ($o -match "successfully") { break }
    Start-Sleep -Seconds 30
  }
  if ("__OFFICE__" -eq "1") {
    $ospp = @("$env:ProgramFiles\Microsoft Office\Office16\OSPP.VBS", "${env:ProgramFiles(x86)}\Microsoft Office\Office16\OSPP.VBS") | Where-Object { Test-Path $_ } | Select-Object -First 1
    if ($ospp) {
      for ($i = 1; $i -le 5; $i++) {
        $o = cscript //nologo $ospp /act | Out-String
        Write-Output "OFFICE_ATTEMPT $i $(($o -replace '(?i)key[^:]*:\s*\S+', 'key: <hidden>').Trim() -replace '\s+', ' ')"
        if ($o -match "Product activation successful") { break }
        Start-Sleep -Seconds 20
      }
      $s = cscript //nologo $ospp /dstatus | Out-String
      $name = ([regex]::Match($s, 'LICENSE NAME:\s*(.+)')).Groups[1].Value.Trim()
      $status = ([regex]::Match($s, 'LICENSE STATUS:\s*(.+)')).Groups[1].Value.Trim()
      Write-Output ("OFFICE name={0} status={1}" -f ($name -replace '\s+', '_'), ($status -replace '[\s-]+', '_'))
    } else { Write-Output "OFFICE name=none status=not_installed" }
  }
} finally { netsh winhttp reset proxy | Out-Null }
$l = Get-CimInstance SoftwareLicensingProduct -Filter "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f'" | Where-Object { $_.PartialProductKey } | Select-Object -First 1
Write-Output ("LICENSE status={0} grace_minutes={1} name={2} channel={3}" -f $l.LicenseStatus, $l.GracePeriodRemaining, ($l.Name -replace "\s+", "_"), (($l.Description -replace "^.*,\s*", "") -replace "\s+", "_"))
# What `slmgr /dli` says, without the partial key line (no key material in the log).
$dli = cscript //nologo "$env:SystemRoot\System32\slmgr.vbs" /dli | Out-String
Write-Output ("DLI " + ((($dli -split "`r?`n") | Where-Object { $_ -and $_ -notmatch "Partial Product Key" }) -join " | "))
Write-Output "DONE"
"""


def run(argv, **kw):
    return subprocess.run(argv, capture_output=True, text=True, check=True, **kw).stdout


def build_argv(domain, work, overlay, nvram, tpm_sock, qmp_sock):
    """The domain's own QEMU command line with only guest-invisible backends
    replaced (activate-golden.py's build_argv, for any sandbox domain)."""
    xml = run(["virsh", "dumpxml", "--inactive", domain])
    xml_path = work / "domain.xml"
    xml_path.write_text(xml)
    words = shlex.split(run(["virsh", "domxml-to-native", "qemu-argv", "--xml", str(xml_path)]))
    while words and "=" in words[0] and not words[0].startswith("-"):
        words.pop(0)
    flags = {"-S", "-no-user-config", "-nodefaults", "-no-shutdown"}
    out, i = [words[0]], 1
    while i < len(words):
        w = words[i]
        if w in flags:
            if w not in ("-S", "-no-shutdown"):
                out.append(w)
            i += 1
            continue
        v = words[i + 1]
        i += 2
        if w in ("-sandbox", "-name") or (w == "-object" and '"masterKey0"' in v):
            continue
        if w == "-chardev" and "id=charmonitor" in v:
            v = f"socket,id=charmonitor,path={qmp_sock},server=on,wait=off"
        elif w == "-chardev" and "id=chrtpm" in v:
            v = f"socket,id=chrtpm,path={tpm_sock}"
        elif w == "-blockdev" and f"{domain}_VARS.fd" in v:
            spec_ = json.loads(v)
            spec_["filename"] = str(nvram)
            v = json.dumps(spec_)
        elif w == "-blockdev" and f"/var/dockge/sandbox/vms/{domain}.qcow2" in v:
            spec_ = json.loads(v)
            spec_["filename"] = str(overlay)
            v = json.dumps(spec_)
        elif w == "-netdev":
            v = (
                f"user,id=hostnet0,net=10.0.5.0/24,dhcpstart=10.0.5.15,restrict=on,"
                f"guestfwd=tcp:{cape.GUEST_PROXY}-cmd:ncat 127.0.0.1 {cape.PROXY_PORT}"
            )
        elif w == "-vnc":
            v = "127.0.0.1:96" + ("," + v.split(",", 1)[1] if "," in v else "")
        out += [w, v]
    joined = " ".join(out)
    for needle in ('type":"tap', "/var/dockge/sandbox/vms/", f"{domain}_VARS.fd", "domain--1-"):
        if needle in joined:
            sys.exit(f"refusing: a live domain resource is still in the command line ({needle})")
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--domain", required=True)
    parser.add_argument("--image", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--log-dir", default=".")
    parser.add_argument("--office", action="store_true")
    # A retail Office key covers one PC (#4182): on a second image's hardware the activation is
    # refused by Microsoft. Windows must still activate; Office is then recorded as not licensed
    # (never worked around) and the run goes on.
    parser.add_argument(
        "--office-best-effort",
        action="store_true",
        help="a failed Office activation is recorded, not fatal",
    )
    args = parser.parse_args()
    if os.geteuid() != 0:
        sys.exit("Run as root")
    domain = args.domain
    image, out, logs = (
        Path(args.image).resolve(),
        Path(args.out).resolve(),
        Path(args.log_dir).resolve(),
    )
    if out.exists():
        sys.exit(f"{out} exists")
    if run(["virsh", "domstate", domain]).strip() != "shut off":
        sys.exit(f"{domain} must be shut off")
    logs.mkdir(parents=True, exist_ok=True)
    dom_uuid = run(["virsh", "domuuid", domain]).strip()
    work = Path(tempfile.mkdtemp(prefix="winsbx-activate-", dir=str(image.parent)))
    overlay, nvram = work / "overlay.qcow2", work / "VARS.fd"
    tpm_dir, tpm_sock, qmp_sock = work / "tpm2", work / "swtpm.sock", work / "qmp.sock"
    procs = []
    try:
        run(
            [
                "qemu-img",
                "create",
                "-q",
                "-f",
                "qcow2",
                "-F",
                "qcow2",
                "-b",
                str(image),
                str(overlay),
            ]
        )
        nv_src = Path(f"/var/lib/libvirt/qemu/nvram/{domain}_VARS.fd")
        if not nv_src.exists():
            # A domain that never booted has no NVRAM yet: start from the template.
            nv_src = Path("/usr/share/edk2/ovmf/OVMF_VARS.secboot.fd")
        shutil.copy2(nv_src, nvram)
        tpm_src = Path(f"/var/lib/libvirt/swtpm/{dom_uuid}/tpm2")
        if tpm_src.exists():
            shutil.copytree(tpm_src, tpm_dir)
        else:
            tpm_dir.mkdir()
        # Stage the activation as a probe job (no live channel into the guest).
        stage = work / "stage"
        stage.mkdir()
        script = ACTIVATE_PS1.replace("__PROXY__", cape.GUEST_PROXY).replace(
            "__OFFICE__", "1" if args.office else "0"
        )
        (stage / "probe.ps1").write_text(script, encoding="utf-8-sig")
        (stage / "job.json").write_text(
            json.dumps(
                {
                    "version": 2,
                    "kind": "probe",
                    "sha256": "0" * 64,
                    "sample_filename": "probe.ps1",
                    "observation_secs": 900,
                    "network_mode": "activation",
                }
            )
        )
        run(["virt-copy-in", "-a", str(overlay), str(stage / "job.json"), "/Analysis"])
        run(["virt-copy-in", "-a", str(overlay), str(stage / "probe.ps1"), "/Analysis/Inbox"])
        proxy_log = logs / "activation-proxy.log"
        procs.append(
            subprocess.Popen(
                [
                    sys.executable,
                    "-I",
                    str(PROXY),
                    "--log",
                    str(proxy_log),
                    "--port",
                    str(cape.PROXY_PORT),
                ]
            )
        )
        procs.append(
            subprocess.Popen(
                [
                    "swtpm",
                    "socket",
                    "--tpm2",
                    "--tpmstate",
                    f"dir={tpm_dir}",
                    "--ctrl",
                    f"type=unixio,path={tpm_sock}",
                ]
            )
        )
        for _ in range(50):
            if tpm_sock.exists():
                break
            time.sleep(0.2)
        argv = build_argv(domain, work, overlay, nvram, tpm_sock, qmp_sock)
        (logs / "activation-qemu-argv.txt").write_text(" ".join(argv) + "\n")
        qemu = subprocess.Popen(
            argv, stdout=open(logs / "activation-qemu.log", "w"), stderr=subprocess.STDOUT
        )
        procs.append(qemu)
        print(
            f"# {domain} hardware booted from {image.name} (overlay); waiting for the guest to run the job and shut down",
            flush=True,
        )
        try:
            qemu.wait(timeout=1800)
        except subprocess.TimeoutExpired:
            cape.qmp(str(qmp_sock), "system_powerdown")
            qemu.wait(timeout=300)
        raw = subprocess.run(
            ["virt-cat", "-a", str(overlay), "/Analysis/Logs/probe-stdout.txt"],
            capture_output=True,
            timeout=300,
        ).stdout
        stdout = (
            raw.decode("utf-16", "replace")
            if raw[:2] in (b"\xff\xfe", b"\xfe\xff")
            else raw.decode("utf-8-sig", "replace")
        )
        (logs / "activation-guest.txt").write_text(stdout)
        print(stdout.strip(), flush=True)
        line = next((x for x in stdout.splitlines() if x.startswith("LICENSE ")), "")
        fields = dict(kv.split("=", 1) for kv in line.split()[1:] if "=" in kv)
        if fields.get("status") != "1":
            sys.exit("Windows activation failed (see activation-proxy.log); nothing written")
        if args.office:
            office = next((x for x in stdout.splitlines() if x.startswith("OFFICE ")), "")
            if not re.search(r"status=_*LICENSED_*(\s|$)", office):
                if not args.office_best_effort:
                    sys.exit("Office activation failed (see activation-proxy.log); nothing written")
                print(
                    "# Office is NOT activated on this image (recorded; --office-best-effort)",
                    flush=True,
                )
        # An evaluation edition counts down; a retail or volume key does not.
        evaluation = "EVAL" in fields.get("channel", "").upper()
        expires = datetime.now(UTC) + timedelta(minutes=int(fields["grace_minutes"]))
        # Remove every trace of the job from the image.
        # virt-customize mounts the Windows volume the way virt-copy-in does
        # (guestfish's plain mount refuses this NTFS volume on EL's appliance).
        done = subprocess.run(
            [
                "virt-customize",
                "-q",
                "-a",
                str(overlay),
                "--no-network",
                "--delete",
                "/Analysis/job.json",
                "--delete",
                "/Analysis/Inbox/probe.ps1",
                "--delete",
                "/Analysis/Logs/*",
            ],
            capture_output=True,
            text=True,
            timeout=900,
        )
        if done.returncode != 0:
            sys.exit(f"could not clean the job from the overlay: {done.stderr.strip()[:300]}")
        left = subprocess.run(
            ["virt-ls", "-a", str(overlay), "/Analysis/Logs"],
            capture_output=True,
            text=True,
            timeout=300,
        ).stdout.split()
        if left:
            sys.exit(f"the overlay still has job logs: {left[:5]}")
        run(["qemu-img", "convert", "-O", "qcow2", str(overlay), str(out)])
        digest = run(["sha256sum", str(out)]).split()[0]
        Path(f"{out}.sha256").write_text(f"{digest}  {out.name}\n")
        os.chmod(out, 0o400)
        os.chmod(f"{out}.sha256", 0o400)
        # The domain keeps the TPM and NVRAM state the activation ran with, so
        # its first real boot is the same machine.
        nv_dst = Path(f"/var/lib/libvirt/qemu/nvram/{domain}_VARS.fd")
        shutil.copy2(nvram, nv_dst)
        tpm_dst = Path(f"/var/lib/libvirt/swtpm/{dom_uuid}/tpm2")
        if tpm_dst.exists():
            shutil.rmtree(tpm_dst)
        tpm_dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copytree(tpm_dir, tpm_dst)
        subprocess.run(["chown", "-R", "tss:tss", str(tpm_dst.parent)], check=False)
        subprocess.run(["chown", "qemu:qemu", str(nv_dst)], check=False)
        subprocess.run(["restorecon", "-R", str(tpm_dst.parent), str(nv_dst)], check=False)
        if evaluation:
            print(f"eval_expires_utc={expires.strftime('%Y-%m-%dT%H:%MZ')}", flush=True)
        else:
            print(f"licence=permanent channel={fields.get('channel', '')}", flush=True)
        print(f"# activated image {out} sha256 {digest}", flush=True)
        return 0
    finally:
        for p in reversed(procs):
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    p.kill()
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
