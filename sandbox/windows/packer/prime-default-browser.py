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

`--webview2 SETUP.exe --webview2-sha256 HEX` (#4644, with --documents) stages
Microsoft's Evergreen Standalone WebView2 installer: the host checks the pinned
sha256 before staging it, the job installs it per machine only when its
Authenticode signature is valid and Microsoft's, and the image is written only
when the runtime reports a version (Windows 10 has none, and Acrobat Reader
stops every PDF at "needs WebView2 to run" without it).

`--documents` (#4622) primes the document apps instead, on an image whose
browser is primed already. A document run otherwise stops at the same kind of
chooser ("Select an app to open this .docx file", Word and LibreOffice both
"New"), and Word, Excel and Acrobat stop at their first-start notices. The job
is `prime-documents.ps1`, run in the guest as the persona with real pointer
input (UI Automation finds the controls): it opens a benign .docx, .xlsx,
.pdf, .rtf, .doc and .xls the way a run does (downloaded, Mark of the Web),
picks the intended app with "Always", answers each first-start notice the way
a person would ("No, don't send optional data", Accept, Done; never "Sign in"
or "Enable Editing"), then opens every type again and reports. The image is
written only when every type opened in its app with no chooser and no other
window, and the probe files and their recent-file entries are gone.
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
import zipfile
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


DOCUMENT_TEXT = "Quarterly order summary - draft"
XML = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'
PACKAGE_RELS = (
    XML
    + '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
    + '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="{}"/>'
    + "</Relationships>"
)


def content_types(overrides):
    parts = "".join(
        f'<Override PartName="{name}" ContentType="{kind}"/>' for name, kind in overrides
    )
    return (
        XML
        + '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        + '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        + '<Default Extension="xml" ContentType="application/xml"/>'
        + parts
        + "</Types>"
    )


def write_zip(path, files):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, body in files.items():
            archive.writestr(name, body)


def make_documents(directory):
    """Benign one-line documents for --documents: .docx, .xlsx, .pdf, .rtf.

    The guest makes the .doc and .xls from these with its LibreOffice, so
    Office sees real legacy files, not renamed ones."""
    ml = "application/vnd.openxmlformats-officedocument"
    write_zip(
        directory / "probe.docx",
        {
            "[Content_Types].xml": content_types(
                [("/word/document.xml", f"{ml}.wordprocessingml.document.main+xml")]
            ),
            "_rels/.rels": PACKAGE_RELS.format("word/document.xml"),
            "word/document.xml": XML
            + '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
            + f"<w:body><w:p><w:r><w:t>{DOCUMENT_TEXT}</w:t></w:r></w:p></w:body></w:document>",
        },
    )
    write_zip(
        directory / "probe.xlsx",
        {
            "[Content_Types].xml": content_types(
                [
                    ("/xl/workbook.xml", f"{ml}.spreadsheetml.sheet.main+xml"),
                    ("/xl/worksheets/sheet1.xml", f"{ml}.spreadsheetml.worksheet+xml"),
                ]
            ),
            "_rels/.rels": PACKAGE_RELS.format("xl/workbook.xml"),
            "xl/workbook.xml": XML
            + '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
            + 'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">'
            + '<sheets><sheet name="Orders" sheetId="1" r:id="rId1"/></sheets></workbook>',
            "xl/_rels/workbook.xml.rels": XML
            + '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
            + '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" '
            + 'Target="worksheets/sheet1.xml"/></Relationships>',
            "xl/worksheets/sheet1.xml": XML
            + '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main"><sheetData><row r="1">'
            + f'<c r="A1" t="inlineStr"><is><t>{DOCUMENT_TEXT}</t></is></c><c r="B1"><v>42</v></c>'
            + "</row></sheetData></worksheet>",
        },
    )
    rtf = "{\\rtf1\\ansi\\deff0{\\fonttbl{\\f0 Calibri;}}\\f0\\fs22 " + DOCUMENT_TEXT + "\\par}\n"
    (directory / "probe.rtf").write_bytes(rtf.encode("ascii"))
    stream = f"BT /F1 18 Tf 72 720 Td ({DOCUMENT_TEXT}) Tj ET".encode()
    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R "
        b"/Resources << /Font << /F1 5 0 R >> >> >>",
        f"<< /Length {len(stream)} >>\nstream\n".encode() + stream + b"\nendstream",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    ]
    pdf, offsets = b"%PDF-1.4\n", []
    for number, body in enumerate(objects, 1):
        offsets.append(len(pdf))
        pdf += f"{number} 0 obj\n".encode() + body + b"\nendobj\n"
    xref = len(pdf)
    pdf += f"xref\n0 {len(objects) + 1}\n0000000000 65535 f \n".encode()
    pdf += b"".join(f"{offset:010d} 00000 n \n".encode() for offset in offsets)
    pdf += (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n".encode()
    )
    (directory / "probe.pdf").write_bytes(pdf)
    return sorted(path.name for path in directory.iterdir() if path.name.startswith("probe."))


def webview2_ok(text):
    """--webview2 acceptance (#4644): the installer's signature was valid and
    Microsoft's, and the runtime reports an installed version."""
    line = next((line for line in text.splitlines() if line.startswith("WEBVIEW2 ")), "")
    fields = dict(kv.split("=", 1) for kv in line.split()[1:] if "=" in kv)
    return (
        fields.get("signature") == "Valid"
        and fields.get("microsoft") == "True"
        and fields.get("version", "none") != "none"
    )


def documents_ok(text):
    """--documents acceptance: every primed type opened in its app with no
    chooser and no other window, and nothing of the probe was left behind."""
    types = next((line.split()[1:] for line in text.splitlines() if line.startswith("TYPES ")), [])
    verified = {}
    for line in text.splitlines():
        parts = line.split()
        if parts[:1] == ["VERIFY"] and len(parts) > 1:
            verified[parts[1]] = dict(kv.split("=", 1) for kv in parts[2:] if "=" in kv)
    good = bool(types) and all(
        verified.get(ext, {}).get("chooser") == "0"
        and verified.get(ext, {}).get("doc_window") == "yes"
        and verified.get(ext, {}).get("other_windows") == "0"
        and verified.get(ext, {}).get("app", "none") != "none"
        for ext in types
    )
    return good and "CLEAN recent_left=0" in text and "DONE" in text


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
    parser.add_argument(
        "--documents",
        action="store_true",
        help="prime the document apps (#4622) instead of the browser",
    )
    parser.add_argument(
        "--webview2",
        help="with --documents: Microsoft's Evergreen Standalone WebView2 installer to install first (#4644)",
    )
    parser.add_argument(
        "--webview2-sha256", help="the installer's pinned sha256; required with --webview2"
    )
    args = parser.parse_args()
    if args.webview2 and not (args.documents and args.webview2_sha256):
        parser.error("--webview2 needs --documents and --webview2-sha256")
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
        probe = (
            (HERE / "prime-documents.ps1").read_text(encoding="utf-8")
            if args.documents
            else PROBE_PS1
        )
        (stage / "probe.ps1").write_text(probe, encoding="utf-8-sig")
        documents = make_documents(stage) if args.documents else []
        if args.webview2:
            setup = stage / "webview2-setup.exe"
            shutil.copyfile(args.webview2, setup)
            digest = run(["sha256sum", str(setup)]).split()[0]
            if digest != args.webview2_sha256.lower():
                sys.exit(
                    f"the WebView2 installer's sha256 is {digest}, not the pinned one; nothing staged"
                )
            print(f"# WebView2 installer sha256 {digest} matches the pin", flush=True)
            documents.append(setup.name)
        (stage / "job.json").write_text(
            json.dumps(
                {
                    "version": 2,
                    "kind": "probe",
                    "sha256": "0" * 64,
                    "sample_filename": "probe.ps1",
                    "observation_secs": 3000 if args.documents else 300,
                    "network_mode": "isolated",
                }
            )
        )
        run(["virt-copy-in", "-a", str(overlay), str(stage / "job.json"), "/Analysis"])
        run(
            [
                "virt-copy-in",
                "-a",
                str(overlay),
                str(stage / "probe.ps1"),
                *[str(stage / name) for name in documents],
                "/Analysis/Inbox",
            ]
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
        # The document job answers its own prompts in the guest; the host only
        # watches for the browser's chooser.
        watcher = threading.Thread(
            target=watch, args=(str(qmp_sock), shots, stop, clicks), daemon=True
        )
        if not args.documents:
            watcher.start()
        try:
            qemu.wait(timeout=3600 if args.documents else 1200)
        except subprocess.TimeoutExpired:
            qmp(str(qmp_sock), "system_powerdown")
            qemu.wait(timeout=300)
        stop.set()
        if watcher.is_alive():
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
        if not args.documents:
            print(f"# pressed Always {len(clicks)} time(s): {clicks}", flush=True)
        fields = {}
        for line in text.splitlines():
            parts = line.split()
            if parts and parts[0] in ("FIRST", "HTTP", "HTTPS", "CHOICE"):
                fields[
                    parts[0] + (":" + parts[1].split("=")[0] if parts[0] == "CHOICE" else "")
                ] = dict(kv.split("=", 1) for kv in parts[1:] if "=" in kv)
        ok = (
            documents_ok(text) and (not args.webview2 or webview2_ok(text))
            if args.documents
            else (
                clicks
                and "DONE" in text
                and all(
                    fields.get(k, {}).get("chooser") == "0"
                    and int(fields.get(k, {}).get("msedge", "0")) > 0
                    for k in ("HTTP", "HTTPS")
                )
            )
        )
        if not ok:
            sys.exit(
                "a chooser or a first-start prompt was not answered, or it came back; nothing written (see prime-guest.txt and prime-shots/)"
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
                *[
                    arg
                    for name in [*documents, "probe.doc", "probe.xls"]
                    for arg in ("--delete", f"/Analysis/Inbox/{name}")
                ],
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
