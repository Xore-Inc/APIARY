#!/usr/bin/env python3
"""prime-default-browser.py: answer Windows' first "Select an app to open this
'http' link" prompt once, in an activated golden image (#4296).

    sudo prime-default-browser.py --domain win11-sandbox --image PATCHED.qcow2 \
        --out PRIMED.qcow2 --log-dir DIR

Why: the image installs Chrome and Firefox next to Edge. Windows 11 marks a
newly registered browser "New" and, the first time a link opens for the user,
shows the chooser (Edge pre-selected, buttons "Always" / "Just once") instead
of opening the default. Nothing in the image build answers it: the shell
rewrites the per-user choice itself on every launch until a person presses
"Always" (observed with the AppDefaults log: "User choice has been reset ...
CurrentDefaultProgId: ." on each launch), `DefaultAssociationsConfiguration`
and a DISM default-apps import do not apply to a profile that already exists,
and the UserChoice keys are protected by UCPD (they cannot be written or
deleted from inside the guest). So the one legitimate way is the one a person
takes: press "Always".

How: the guest boots from a throwaway overlay with the domain's own QEMU
command line (the same hardware identity as a real run, a copy of its TPM and
NVRAM, no network at all). An offline-staged "probe" job opens an http link at
logon; this script watches the guest screen over QMP and, when the chooser is
up, moves the pointer onto "Always" and clicks it. The job then opens an http
and an https link again and reports whether the chooser came back and whether
Edge started. The overlay becomes the new image only if the chooser stayed
away and Edge started. The job and its logs are removed before the image is
written; the domain's TPM/NVRAM are not touched.

Output: PRIMED.qcow2 (+ .sha256, 0400) and `PRIME ok` on stdout.
"""

import argparse
import importlib.util
import json
import os
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import zlib
from pathlib import Path

HERE = Path(__file__).resolve().parent
os.environ.setdefault("LIBGUESTFS_BACKEND", "direct")
_spec = importlib.util.spec_from_file_location("activate_sandbox", HERE / "activate-sandbox.py")
activate = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(activate)
run = activate.run

PROBE_PS1 = r"""
$ErrorActionPreference = "Continue"
function Count($n) { @(Get-Process $n -ErrorAction SilentlyContinue).Count }
function Clear { Get-Process OpenWith, msedge -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue; Start-Sleep -Seconds 3 }
# A link opened by anything; the host presses "Always" when the chooser shows.
Start-Sleep -Seconds 20
Start-Process "http://127.0.0.1/"
$deadline = (Get-Date).AddSeconds(150)
while ((Get-Date) -lt $deadline -and (Count msedge) -eq 0) { Start-Sleep -Seconds 3 }
Write-Output ("FIRST chooser={0} msedge={1}" -f (Count OpenWith), (Count msedge))
Clear
Start-Process "http://127.0.0.1/"
Start-Sleep -Seconds 15
Write-Output ("HTTP chooser={0} msedge={1}" -f (Count OpenWith), (Count msedge))
Clear
Start-Process "https://127.0.0.1/"
Start-Sleep -Seconds 15
Write-Output ("HTTPS chooser={0} msedge={1}" -f (Count OpenWith), (Count msedge))
Clear
foreach ($p in "http", "https") {
  $k = "HKCU:\Software\Microsoft\Windows\Shell\Associations\UrlAssociations\$p\UserChoice"
  Write-Output ("CHOICE {0}={1}" -f $p, $(if (Test-Path $k) { (Get-ItemProperty $k).ProgId } else { "none" }))
}
Write-Output "DONE"
"""


def qmp(path, execute, arguments=None, timeout=15):
    """One QMP command on the domain's monitor socket; the reply's return value."""
    s = socket.socket(socket.AF_UNIX)
    s.settimeout(timeout)
    s.connect(path)
    f = s.makefile("rw")
    f.readline()
    reply = {}
    for cmd in (
        {"execute": "qmp_capabilities"},
        {"execute": execute, **({"arguments": arguments} if arguments else {})},
    ):
        f.write(json.dumps(cmd) + "\n")
        f.flush()
        while True:
            reply = json.loads(f.readline())
            if "return" in reply or "error" in reply:
                break
    s.close()
    if "error" in reply:
        raise RuntimeError(reply["error"].get("desc", "qmp error"))
    return reply["return"]


def decode_png(path):
    """(w, h, rows, bytes per pixel) of an 8-bit RGB(A) PNG (QEMU's screendump)."""
    data = Path(path).read_bytes()
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        raise ValueError("not a PNG")
    pos, idat, w, h, depth, ctype, interlace = 8, b"", 0, 0, 0, 0, 0
    while pos < len(data):
        n, t = struct.unpack(">I4s", data[pos : pos + 8])
        body = data[pos + 8 : pos + 8 + n]
        pos += 12 + n
        if t == b"IHDR":
            w, h, depth, ctype, _, _, interlace = struct.unpack(">IIBBBBB", body)
        elif t == b"IDAT":
            idat += body
    if depth != 8 or ctype not in (2, 6) or interlace:
        raise ValueError("unsupported PNG")
    bpp = 3 if ctype == 2 else 4
    stride = w * bpp
    raw = zlib.decompress(idat)
    rows, prev, o = [], bytearray(stride), 0
    for _ in range(h):
        f = raw[o]
        line = bytearray(raw[o + 1 : o + 1 + stride])
        o += 1 + stride
        for i in range(stride):
            a = line[i - bpp] if i >= bpp else 0
            b = prev[i]
            c = prev[i - bpp] if i >= bpp else 0
            if f == 1:
                line[i] = (line[i] + a) & 255
            elif f == 2:
                line[i] = (line[i] + b) & 255
            elif f == 3:
                line[i] = (line[i] + (a + b) // 2) & 255
            elif f == 4:
                p = a + b - c
                pa, pb, pc = abs(p - a), abs(p - b), abs(p - c)
                line[i] = (line[i] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 255
        rows.append(line)
        prev = line
    return w, h, rows, bpp


# What the chooser looks like and where to press, in a 1920x1080 frame. Windows 11: a white
# card with "Always" / "Just once" buttons (the 1728-wide desktop is centred in the frame, so
# the pointer fraction is not x/1920). Windows 10: "How do you want to open this?" with an
# "Always use this app" box and OK, on a full-width desktop.
LAYOUTS = {
    "win11": {
        "card": [(680, 255), (1240, 255), (680, 745), (1240, 745), (960, 270)],
        "presses": [(0.425, 798 / 1080)],
    },
    "win10": {
        "card": [(770, 285), (1140, 285), (770, 782), (1140, 782), (960, 285)],
        "presses": [(795 / 1920, 695 / 1080), (1026 / 1920, 751 / 1080)],
    },
}
LAYOUT = LAYOUTS["win11"]


def chooser_up(image):
    """The chooser is a white card in the middle of the screen; the desktop
    around it is not white. Points are in a 1920x1080 frame."""
    w, h, rows, bpp = image

    def px(x, y):
        x, y = min(w - 1, int(x * w / 1920)), min(h - 1, int(y * h / 1080))
        return tuple(rows[y][x * bpp : x * bpp + 3])

    card = [px(x, y) for x, y in LAYOUT["card"]]
    return all(min(c) >= 244 for c in card) and min(px(300, 200)) < 244 and min(px(1500, 300)) < 244


def press_always(sock):
    """Pointer onto each control of the layout in turn (the tablet takes 0..32767
    across the screen), press, release: "Always" on Windows 11; the "Always use
    this app" box, then OK, on Windows 10."""
    for fx, fy in LAYOUT["presses"]:
        x, y = int(fx * 32767), int(fy * 32767)
        qmp(
            sock,
            "input-send-event",
            {
                "events": [
                    {"type": "abs", "data": {"axis": "x", "value": x}},
                    {"type": "abs", "data": {"axis": "y", "value": y}},
                ]
            },
        )
        time.sleep(0.5)
        qmp(
            sock,
            "input-send-event",
            {"events": [{"type": "btn", "data": {"down": True, "button": "left"}}]},
        )
        time.sleep(0.15)
        qmp(
            sock,
            "input-send-event",
            {"events": [{"type": "btn", "data": {"down": False, "button": "left"}}]},
        )
        time.sleep(0.8)


def watch(sock, shots, stop, clicks):
    """Press "Always" whenever the chooser has been up for two looks in a row."""
    seen = 0
    while not stop.is_set():
        try:
            png = shots / "now.png"
            qmp(sock, "screendump", {"filename": str(png), "format": "png"})
            up = chooser_up(decode_png(png))
        except Exception:
            up = False
        seen = seen + 1 if up else 0
        if seen >= 2:
            try:
                press_always(sock)
                clicks.append(time.strftime("%H:%M:%S"))
                (shots / f"clicked-{len(clicks)}.png").write_bytes((shots / "now.png").read_bytes())
            except Exception:
                pass
            seen = 0
            time.sleep(6)
        stop.wait(2)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--domain", required=True)
    parser.add_argument("--image", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--log-dir", default=".")
    parser.add_argument(
        "--layout",
        choices=sorted(LAYOUTS),
        default="win11",
        help="which Windows' chooser to answer",
    )
    args = parser.parse_args()
    global LAYOUT
    LAYOUT = LAYOUTS[args.layout]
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
    work = Path(tempfile.mkdtemp(prefix="winsbx-prime-", dir=str(image.parent)))
    overlay, nvram = work / "overlay.qcow2", work / "VARS.fd"
    tpm_dir, tpm_sock, qmp_sock = work / "tpm2", work / "swtpm.sock", work / "qmp.sock"
    shots = logs / "prime-shots"
    shots.mkdir(exist_ok=True)
    procs, stop, clicks = [], threading.Event(), []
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
            nv_src = Path("/usr/share/edk2/ovmf/OVMF_VARS.secboot.fd")
        shutil.copy2(nv_src, nvram)
        tpm_src = Path(f"/var/lib/libvirt/swtpm/{dom_uuid}/tpm2")
        if tpm_src.exists():
            shutil.copytree(tpm_src, tpm_dir)
        else:
            tpm_dir.mkdir()
        stage = work / "stage"
        stage.mkdir()
        (stage / "probe.ps1").write_text(PROBE_PS1, encoding="utf-8-sig")
        (stage / "job.json").write_text(
            json.dumps(
                {
                    "version": 2,
                    "kind": "probe",
                    "sha256": "0" * 64,
                    "sample_filename": "probe.ps1",
                    "observation_secs": 300,
                    "network_mode": "isolated",
                }
            )
        )
        run(["virt-copy-in", "-a", str(overlay), str(stage / "job.json"), "/Analysis"])
        run(["virt-copy-in", "-a", str(overlay), str(stage / "probe.ps1"), "/Analysis/Inbox"])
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
        argv = activate.build_argv(domain, work, overlay, nvram, tpm_sock, qmp_sock)
        # No network at all: the guest only has to open a link, not fetch it.
        argv = [
            ("user,id=hostnet0,restrict=on" if a.startswith("user,id=hostnet0") else a)
            for a in argv
        ]
        (logs / "prime-qemu-argv.txt").write_text(" ".join(argv) + "\n")
        qemu = subprocess.Popen(
            argv, stdout=open(logs / "prime-qemu.log", "w"), stderr=subprocess.STDOUT
        )
        procs.append(qemu)
        for _ in range(100):
            if qmp_sock.exists():
                break
            time.sleep(0.2)
        print(
            f"# {domain} hardware booted from {image.name} (overlay, no network); watching for the chooser",
            flush=True,
        )
        watcher = threading.Thread(
            target=watch, args=(str(qmp_sock), shots, stop, clicks), daemon=True
        )
        watcher.start()
        try:
            qemu.wait(timeout=1200)
        except subprocess.TimeoutExpired:
            qmp(str(qmp_sock), "system_powerdown")
            qemu.wait(timeout=300)
        stop.set()
        watcher.join(timeout=30)
        raw = subprocess.run(
            ["virt-cat", "-a", str(overlay), "/Analysis/Logs/probe-stdout.txt"],
            capture_output=True,
            timeout=300,
        ).stdout
        text = (
            raw.decode("utf-16", "replace")
            if raw[:2] in (b"\xff\xfe", b"\xfe\xff")
            else raw.decode("utf-8-sig", "replace")
        )
        (logs / "prime-guest.txt").write_text(text)
        print(text.strip(), flush=True)
        print(f"# pressed Always {len(clicks)} time(s): {clicks}", flush=True)
        fields = {}
        for line in text.splitlines():
            parts = line.split()
            if parts and parts[0] in ("FIRST", "HTTP", "HTTPS", "CHOICE"):
                fields[
                    parts[0] + (":" + parts[1].split("=")[0] if parts[0] == "CHOICE" else "")
                ] = dict(kv.split("=", 1) for kv in parts[1:] if "=" in kv)
        ok = (
            clicks
            and "DONE" in text
            and all(
                fields.get(k, {}).get("chooser") == "0"
                and int(fields.get(k, {}).get("msedge", "0")) > 0
                for k in ("HTTP", "HTTPS")
            )
        )
        if not ok:
            sys.exit(
                "the chooser was not answered, or it came back; nothing written (see prime-guest.txt and prime-shots/)"
            )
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
        print(f"PRIME ok image {out} sha256 {digest}", flush=True)
        return 0
    finally:
        stop.set()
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
