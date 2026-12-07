#!/usr/bin/env python3
"""install-ca-golden.py: trust the sandbox's interception CA in an existing
win11-cape golden image (#4102 phase 3, #4159).

The HTTPS MITM mode decrypts the guest's TLS with a long-lived CA created by
netgw.py (public certificate: /etc/honeypot-sandbox/ca/ca.pem; the key never
leaves the host). The Windows guest has to trust it from the first byte, so it
belongs in the image, not in a run. win11-cape.pkr.hcl installs it for every
future build (step 3b); this tool does the same on the image that already
exists, without a two-hour rebuild, and keeps the activation: it boots the
image on the win11-cape domain's own virtual hardware (activate-golden.py's
build_argv), with a QEMU user network that has no route anywhere, installs the
certificate through the CAPE agent, verifies it, shuts the guest down cleanly
and flattens overlay + image into a new file with its own .sha256. The old
image is untouched; `install-host.sh --golden-only --golden-from` swaps it in
with a rollback copy.

Usage: install-ca-golden.py --image CURRENT.qcow2 --out NEW.qcow2 [--ca ca.pem] [--log-dir DIR]
Stdlib only. Run as root with win11-cape shut off.
"""

import argparse
import base64
import importlib.util
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("activate_golden", HERE / "activate-golden.py")
ag = importlib.util.module_from_spec(spec)
sys.modules["activate_golden"] = ag
spec.loader.exec_module(ag)

INSTALL_PS1 = r"""
$ErrorActionPreference = "Continue"
certutil -addstore -f Root C:\apiary-ca\ca.pem | Out-String | ForEach-Object { Write-Output ("CERTUTIL " + ($_ -replace "\s+", " ")) }
$c = Get-ChildItem Cert:\LocalMachine\Root | Where-Object { $_.Subject -like "*APIARY Sandbox Interception CA*" }
if ($c) { Write-Output ("CA_TRUSTED " + $c.Thumbprint) } else { Write-Output "CA_MISSING" }
$l = Get-CimInstance SoftwareLicensingProduct -Filter "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f'" | Where-Object { $_.PartialProductKey } | Select-Object -First 1
Write-Output ("LICENSE status={0} grace_minutes={1}" -f $l.LicenseStatus, $l.GracePeriodRemaining)
"""


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--ca", default="/etc/honeypot-sandbox/ca/ca.pem")
    parser.add_argument("--log-dir", default=".")
    args = parser.parse_args()
    if os.geteuid() != 0:
        sys.exit("Run as root")
    image, out, logs = (
        Path(args.image).resolve(),
        Path(args.out).resolve(),
        Path(args.log_dir).resolve(),
    )
    ca = Path(args.ca)
    if out.exists():
        sys.exit(f"{out} exists")
    subprocess.run(
        ["openssl", "x509", "-in", str(ca), "-noout", "-subject"], check=True, capture_output=True
    )
    if ag.run(["virsh", "domstate", ag.DOMAIN]).strip() != "shut off":
        sys.exit(f"{ag.DOMAIN} must be shut off")
    dom_uuid = ag.run(["virsh", "domuuid", ag.DOMAIN]).strip()
    logs.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="cape-ca-", dir=str(out.parent)))
    overlay, nvram = work / "overlay.qcow2", work / "VARS.fd"
    tpm_dir, tpm_sock, qmp_sock = work / "tpm2", work / "swtpm.sock", work / "qmp.sock"
    procs = []
    try:
        ag.run(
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
        shutil.copy2(f"/var/lib/libvirt/qemu/nvram/{ag.DOMAIN}_VARS.fd", nvram)
        shutil.copytree(f"/var/lib/libvirt/swtpm/{dom_uuid}/tpm2", tpm_dir)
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
        argv = ag.build_argv(work, overlay, nvram, tpm_sock, qmp_sock)
        (logs / "ca-qemu-argv.txt").write_text(" ".join(shlex.quote(a) for a in argv) + "\n")
        qemu = subprocess.Popen(
            argv, stdout=open(logs / "ca-qemu.log", "w"), stderr=subprocess.STDOUT
        )
        procs.append(qemu)
        print(
            f"# {ag.DOMAIN} hardware booted from {image.name} (overlay, no route); waiting for the CAPE agent",
            flush=True,
        )
        deadline, hello = time.time() + 900, None
        while time.time() < deadline and qemu.poll() is None:
            try:
                hello = ag.agent("/")
                break
            except OSError:
                time.sleep(5)
        if hello is None:
            sys.exit("the CAPE agent never answered; nothing written")
        ag.agent(
            "/store",
            fields={"filepath": "C:/apiary-ca/ca.pem"},
            files={"file": ("ca.pem", ca.read_bytes())},
            timeout=30,
        )
        ag.agent(
            "/store",
            fields={"filepath": "C:/apiary-ca/i.ps1"},
            files={"file": ("i.ps1", INSTALL_PS1.encode("utf-8-sig"))},
            timeout=30,
        )
        reply = ag.agent(
            "/execute",
            fields={
                "command": "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:/apiary-ca/i.ps1",
                "encoding": "base64",
            },
            timeout=300,
        )
        stdout = base64.b64decode(reply.get("stdout") or "").decode("utf-8", "replace")
        (logs / "ca-guest.txt").write_text(stdout)
        print(stdout.strip(), flush=True)
        if "CA_TRUSTED" not in stdout:
            sys.exit("the CA is not in the machine Root store; nothing written")
        line = next((x for x in stdout.splitlines() if x.startswith("LICENSE ")), "")
        if "status=1" not in line:
            sys.exit("the image is not activated any more; nothing written")
        ag.agent(
            "/execute",
            fields={"command": "cmd /c rmdir /s /q C:\\apiary-ca & shutdown /s /t 5 /f"},
            timeout=60,
        )
        try:
            qemu.wait(timeout=600)
        except subprocess.TimeoutExpired:
            ag.qmp(str(qmp_sock), "system_powerdown")
            qemu.wait(timeout=300)
        ag.run(["qemu-img", "convert", "-O", "qcow2", str(overlay), str(out)])
        digest = ag.run(["sha256sum", str(out)]).split()[0]
        Path(f"{out}.sha256").write_text(f"{digest}  {out.name}\n")
        os.chmod(out, 0o400)
        os.chmod(f"{out}.sha256", 0o400)
        eval_file = Path(f"{image}.eval")
        if eval_file.exists():
            shutil.copyfile(eval_file, f"{out}.eval")
        print(f"# image with the interception CA: {out} sha256 {digest}", flush=True)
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
