#!/usr/bin/env python3
"""activate-golden.py: activate the Windows evaluation in a freshly built
win11-cape image on the exact virtual hardware it will run on (#4049).

Why not during the Packer build: Windows ties activation to a hardware ID
(msft:rm/algorithm/hwid/4.0). The Packer VM (IDE disk, 12 vCPUs, no SMBIOS
identity, no Secure Boot) and the win11-cape domain (SATA disk with a fixed
serial, 8 vCPUs, Dell SMBIOS, Secure Boot, TPM) differ beyond tolerance: an
image activated in the build came up as "Notification, 0xC004F00F" (hardware
changed) under the real domain, i.e. not genuine with hourly shutdowns.

What this does, as root, with win11-cape shut off:
  1. asks libvirt for the domain's own QEMU command line
     (`virsh domxml-to-native qemu-argv`), so CPU, memory, SMBIOS, UUID,
     firmware, disk serial and model, NIC model and MAC are identical;
  2. swaps in, guest-invisibly: a throwaway overlay on the candidate image,
     a copy of the domain's NVRAM and of its TPM state (the live ones are
     never touched), its own QMP socket and VNC display, and for the NIC
     backend a QEMU user network with restrict=on (no route anywhere) whose
     only openings are a loopback host forward to the CAPE agent and one
     guestfwd address (10.0.5.4:3128) piped to activation-proxy.py, the
     allow-list proxy that only lets the Microsoft licensing hosts through;
  3. waits for the CAPE agent (the autologon proves itself here), sets the
     guest's WinHTTP proxy, runs `slmgr /ato`, resets the proxy, records
     the licence state, and shuts the guest down cleanly;
  4. flattens overlay + candidate into the output image and writes its
     .sha256. The output is what install-host.sh --golden-only installs.

Usage: activate-golden.py --image BUILT.qcow2 --out ACTIVATED.qcow2 [--log-dir DIR]
Stdlib only. Prints the licence line (expiry in UTC computed on the host).
"""

import argparse
import base64
import json
import os
import shlex
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

DOMAIN = "win11-cape"
AGENT_PORT = 18000
PROXY_PORT = 3128
GUEST_PROXY = f"10.0.5.4:{PROXY_PORT}"
HERE = Path(__file__).resolve().parent

ACTIVATE_PS1 = r"""
$ErrorActionPreference = "Continue"
netsh winhttp set proxy proxy-server="__PROXY__" bypass-list="<local>" | Out-Null
# Windows' own at-logon auto-activation (which cannot get out) may still be
# running: /ato then fails with 0xC004E028 (activation in progress). Retry.
try {
  for ($i = 1; $i -le 10; $i++) {
    $o = cscript //nologo "$env:SystemRoot\System32\slmgr.vbs" /ato | Out-String
    Write-Output "ATTEMPT $i $($o.Trim() -replace '\s+', ' ')"
    if ($o -match "successfully") { break }
    Start-Sleep -Seconds 30
  }
} finally { netsh winhttp reset proxy | Out-Null }
$l = Get-CimInstance SoftwareLicensingProduct -Filter "ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f'" | Where-Object { $_.PartialProductKey } | Select-Object -First 1
Write-Output ("LICENSE status={0} grace_minutes={1} name={2}" -f $l.LicenseStatus, $l.GracePeriodRemaining, ($l.Name -replace "\s+", "_"))
Write-Output ("WINHTTP {0}" -f ((netsh winhttp show proxy) -join " ").Trim())
"""


def run(argv, **kw):
    return subprocess.run(argv, capture_output=True, text=True, check=True, **kw).stdout


def agent(path, fields=None, files=None, timeout=10):
    url = f"http://127.0.0.1:{AGENT_PORT}{path}"
    if fields is None and files is None:
        with urllib.request.urlopen(url, timeout=timeout) as response:
            return json.loads(response.read())
    boundary = uuid.uuid4().hex
    body = b""
    for key, value in (fields or {}).items():
        body += f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"\r\n\r\n{value}\r\n'.encode()
    for key, (name, data) in (files or {}).items():
        body += (
            (
                f'--{boundary}\r\nContent-Disposition: form-data; name="{key}"; filename="{name}"\r\n'
                "Content-Type: application/octet-stream\r\n\r\n"
            ).encode()
            + data
            + b"\r\n"
        )
    body += f"--{boundary}--\r\n".encode()
    request = urllib.request.Request(
        url, data=body, headers={"Content-Type": f"multipart/form-data; boundary={boundary}"}
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        return json.loads(response.read())


def qmp(sock_path, command):
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(10)
    s.connect(sock_path)
    f = s.makefile("rw")
    f.readline()
    for cmd in ({"execute": "qmp_capabilities"}, {"execute": command}):
        f.write(json.dumps(cmd) + "\n")
        f.flush()
        f.readline()
    s.close()


def build_argv(work, overlay, nvram, tpm_sock, qmp_sock):
    """The domain's own argv with only guest-invisible backends replaced."""
    xml = run(["virsh", "dumpxml", "--inactive", DOMAIN])
    xml_path = work / "domain.xml"
    xml_path.write_text(xml)
    words = shlex.split(run(["virsh", "domxml-to-native", "qemu-argv", "--xml", str(xml_path)]))
    while words and "=" in words[0] and not words[0].startswith("-"):
        words.pop(0)  # environment prefix
    flags = {"-S", "-no-user-config", "-nodefaults", "-no-shutdown"}
    out, i = [words[0]], 1
    while i < len(words):
        w = words[i]
        if w in flags:
            if w not in ("-S", "-no-shutdown"):  # start running; exit on guest shutdown
                out.append(w)
            i += 1
            continue
        v = words[i + 1]
        i += 2
        if w in ("-sandbox", "-name") or (w == "-object" and '"masterKey0"' in v):
            continue  # -sandbox spawn=deny would block the guestfwd command
        if w == "-chardev" and "id=charmonitor" in v:
            v = f"socket,id=charmonitor,path={qmp_sock},server=on,wait=off"
        elif w == "-chardev" and "id=chrtpm" in v:
            v = f"socket,id=chrtpm,path={tpm_sock}"
        elif w == "-blockdev" and "win11-cape_VARS.fd" in v:
            spec = json.loads(v)
            spec["filename"] = str(nvram)
            v = json.dumps(spec)
        elif w == "-blockdev" and "/var/dockge/sandbox/vms/win11-cape.qcow2" in v:
            spec = json.loads(v)
            spec["filename"] = str(overlay)
            v = json.dumps(spec)
        elif w == "-netdev":
            v = (
                f"user,id=hostnet0,net=10.0.5.0/24,dhcpstart=10.0.5.15,restrict=on,"
                f"hostfwd=tcp:127.0.0.1:{AGENT_PORT}-:8000,guestfwd=tcp:{GUEST_PROXY}-cmd:ncat 127.0.0.1 {PROXY_PORT}"
            )
        elif w == "-vnc":
            v = "127.0.0.1:97" + ("," + v.split(",", 1)[1] if "," in v else "")
        out += [w, v]
    joined = " ".join(out)
    for needle in ('type":"tap', "/var/dockge/sandbox/vms/", "win11-cape_VARS.fd", "domain--1-"):
        if needle in joined:
            sys.exit(f"refusing: a live domain resource is still in the command line ({needle})")
    return out


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--log-dir", default=".")
    args = parser.parse_args()
    if os.geteuid() != 0:
        sys.exit("Run as root")
    image, out, logs = (
        Path(args.image).resolve(),
        Path(args.out).resolve(),
        Path(args.log_dir).resolve(),
    )
    if out.exists():
        sys.exit(f"{out} exists")
    if run(["virsh", "domstate", DOMAIN]).strip() != "shut off":
        sys.exit(f"{DOMAIN} must be shut off")
    dom_uuid = run(["virsh", "domuuid", DOMAIN]).strip()
    logs.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="cape-activate-", dir=str(image.parent)))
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
        shutil.copy2(f"/var/lib/libvirt/qemu/nvram/{DOMAIN}_VARS.fd", nvram)
        shutil.copytree(f"/var/lib/libvirt/swtpm/{dom_uuid}/tpm2", tpm_dir)
        proxy_log = logs / "activation-proxy.log"
        procs.append(
            subprocess.Popen(
                [
                    sys.executable,
                    "-I",
                    str(HERE / "activation-proxy.py"),
                    "--log",
                    str(proxy_log),
                    "--port",
                    str(PROXY_PORT),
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
        argv = build_argv(work, overlay, nvram, tpm_sock, qmp_sock)
        (logs / "activation-qemu-argv.txt").write_text(
            " ".join(shlex.quote(a) for a in argv) + "\n"
        )
        qemu = subprocess.Popen(
            argv, stdout=open(logs / "activation-qemu.log", "w"), stderr=subprocess.STDOUT
        )
        procs.append(qemu)
        print(
            f"# {DOMAIN} hardware booted from {image.name} (overlay); waiting for the CAPE agent",
            flush=True,
        )
        deadline, hello = time.time() + 900, None
        while time.time() < deadline and qemu.poll() is None:
            try:
                hello = agent("/")
                break
            except OSError:
                time.sleep(5)
        if hello is None:
            sys.exit("the CAPE agent never answered (autologon or agent broken); nothing written")
        print(f"# agent: {json.dumps(hello)[:100]}", flush=True)
        script = ACTIVATE_PS1.replace("__PROXY__", GUEST_PROXY)
        agent(
            "/store",
            fields={"filepath": "C:/apiary-activate/a.ps1"},
            files={"file": ("a.ps1", script.encode("utf-8-sig"))},
            timeout=30,
        )
        reply = agent(
            "/execute",
            fields={
                "command": "powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File C:/apiary-activate/a.ps1",
                "encoding": "base64",
            },
            timeout=600,
        )
        stdout = base64.b64decode(reply.get("stdout") or "").decode("utf-8", "replace")
        (logs / "activation-guest.txt").write_text(stdout)
        print(stdout.strip(), flush=True)
        line = next((x for x in stdout.splitlines() if x.startswith("LICENSE ")), "")
        fields = dict(kv.split("=", 1) for kv in line.split()[1:] if "=" in kv)
        if fields.get("status") != "1":
            sys.exit("activation failed (see activation-proxy.log); nothing written")
        expires = datetime.now(UTC) + timedelta(minutes=int(fields["grace_minutes"]))
        print(f"eval_expires_utc={expires.strftime('%Y-%m-%dT%H:%MZ')}", flush=True)
        # Clean the staged script, then a clean shutdown so the licence store is on disk.
        agent(
            "/execute",
            fields={"command": "cmd /c rmdir /s /q C:\\apiary-activate & shutdown /s /t 5 /f"},
            timeout=60,
        )
        try:
            qemu.wait(timeout=600)
        except subprocess.TimeoutExpired:
            qmp(str(qmp_sock), "system_powerdown")
            qemu.wait(timeout=300)
        run(["qemu-img", "convert", "-O", "qcow2", str(overlay), str(out)])
        digest = run(["sha256sum", str(out)]).split()[0]
        Path(f"{out}.sha256").write_text(f"{digest}  {out.name}\n")
        os.chmod(out, 0o400)
        os.chmod(f"{out}.sha256", 0o400)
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
