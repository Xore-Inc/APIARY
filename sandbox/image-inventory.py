#!/usr/bin/env python3
"""image-inventory.py: what a golden image really contains (#4224, #4221).

Run at image build time (and once for images built before this existed). It
inspects the image read-only with libguestfs and writes one JSON file per
image into /var/lib/apiary-image-inventory/<route>/<image>.json:

  * applications with version and publisher (virt-inspector, from the guest's
    own uninstall registry or package database);
  * hot fixes: the KB and cumulative-update packages under
    C:\\Windows\\servicing\\Packages (virt-ls);
  * display languages: HKLM\\SYSTEM\\ControlSet001\\Control\\MUI\\UILanguages
    (virt-win-reg), or LANG from /etc/default/locale on Linux;
  * browsers the run options can name (edge, chrome, firefox), from the
    applications;
  * software sets: "office" when Microsoft Office is installed, else "base";
  * the image's SHA-256, taken from the build's own `<image>.sha256` sidecar,
    so the readiness probe lists an inventory only while it matches the file.

The analyzer readiness probe (scripts/analyzer-readiness-probe.py) serves the
files to the backend under `image_inventory`; the run dialog's Applications
and Hot fixes tabs, its browser select and its locale / software set choices
read them from there.

Usage: image-inventory.py --route windows-sandbox --image win11 --disk /path/win11-sandbox.qcow2 [--out DIR]
       image-inventory.py --refresh   (every known golden image whose inventory is missing or stale)
Stdlib only. Never writes to the image.
"""

from __future__ import annotations

import argparse
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from pathlib import Path

OUT = Path(os.environ.get("IMAGE_INVENTORY_DIR", "/var/lib/apiary-image-inventory"))
ROUTES = ("windows-sandbox", "cape", "linux-sandbox")
IMAGE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,31}$")
MAX_APPS = 600
BROWSERS = (
    ("edge", "Microsoft Edge", re.compile(r"^microsoft edge$", re.I)),
    ("chrome", "Google Chrome", re.compile(r"^google chrome$", re.I)),
    ("firefox", "Mozilla Firefox", re.compile(r"^mozilla firefox", re.I)),
)
KB_RE = re.compile(
    r"^Package_for_(KB\d{6,8}|RollupFix|ServicingStack|DotNetRollup)[^/]*\.mum$", re.I
)
LOCALE_RE = re.compile(r"^[a-z]{2,3}-[A-Z]{2}$")


def run(argv: list[str], timeout: int = 1800) -> str:
    env = dict(os.environ, LIBGUESTFS_BACKEND=os.environ.get("LIBGUESTFS_BACKEND", "direct"))
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=env)
    if proc.returncode != 0:
        raise RuntimeError(f"{argv[0]} failed ({proc.returncode}): {proc.stderr.strip()[:400]}")
    return proc.stdout


def inspect(disk: Path) -> ET.Element:
    xml = run(["virt-inspector", "--no-icon", "--format=qcow2", "-a", str(disk)])
    root = ET.fromstring(xml)  # noqa: S314 - virt-inspector output for our own image
    os_el = root.find("operatingsystem")
    if os_el is None:
        raise RuntimeError("virt-inspector found no operating system")
    return os_el


def text(el: ET.Element | None, tag: str) -> str:
    if el is None:
        return ""
    found = el.find(tag)
    return (found.text or "").strip() if found is not None and found.text else ""


def applications(os_el: ET.Element) -> list[dict]:
    apps = []
    for app in os_el.iterfind("applications/application"):
        name = text(app, "display_name") or text(app, "name")
        if not name:
            continue
        apps.append(
            {
                "name": name[:200],
                "version": text(app, "version")[:60],
                "publisher": text(app, "publisher")[:120],
                "key": text(app, "name")[:200],
            }
        )
    apps.sort(key=lambda a: a["name"].lower())
    return apps[:MAX_APPS]


def hotfixes(disk: Path) -> list[dict]:
    try:
        listing = run(
            ["virt-ls", "--format=qcow2", "-a", str(disk), "/Windows/servicing/Packages"],
            timeout=900,
        )
    except RuntimeError:
        return []
    seen: dict[str, dict] = {}
    for name in listing.splitlines():
        m = KB_RE.match(name.strip())
        if not m:
            continue
        kind = m.group(1)
        version = name.split("~")[-1].removesuffix(".mum") if "~" in name else ""
        key = kind if kind.upper().startswith("KB") else f"{kind} {version}"
        description = {
            "RollupFix": "Cumulative update",
            "ServicingStack": "Servicing stack update",
            "DotNetRollup": ".NET cumulative update",
        }.get(kind, "Update")
        seen.setdefault(
            key,
            {
                "id": key if kind.upper().startswith("KB") else f"{description} {version}".strip(),
                "description": description,
            },
        )
    return sorted(seen.values(), key=lambda h: h["id"])


def windows_locales(disk: Path) -> list[str]:
    try:
        out = run(
            [
                "virt-win-reg",
                "--format=qcow2",
                str(disk),
                r"HKLM\SYSTEM\ControlSet001\Control\MUI\UILanguages",
            ],
            timeout=900,
        )
    except RuntimeError:
        return []
    found = []
    for line in out.splitlines():
        m = re.match(
            r"^\[HKEY_LOCAL_MACHINE\\SYSTEM\\ControlSet001\\Control\\MUI\\UILanguages\\([^\]\\]+)\]$",
            line.strip(),
        )
        if m and LOCALE_RE.match(m.group(1)) and m.group(1) not in found:
            found.append(m.group(1))
    return found


def linux_locales(disk: Path) -> list[str]:
    try:
        out = run(
            ["virt-cat", "--format=qcow2", "-a", str(disk), "/etc/default/locale"], timeout=600
        )
    except RuntimeError:
        return []
    for line in out.splitlines():
        if line.startswith("LANG="):
            value = line.split("=", 1)[1].strip().strip('"').split(".")[0].replace("_", "-")
            return [value] if LOCALE_RE.match(value) else []
    return []


LINUX_BROWSERS = {
    "firefox": ("firefox", "Mozilla Firefox"),
    "google-chrome-stable": ("chrome", "Google Chrome"),
}


def _tar(disk: Path, path: str) -> dict[str, bytes]:
    """Files under `path` in the image (virt-tar-out), name -> bytes."""
    import tarfile

    env = dict(os.environ, LIBGUESTFS_BACKEND=os.environ.get("LIBGUESTFS_BACKEND", "direct"))
    proc = subprocess.run(
        ["virt-tar-out", "--format=qcow2", "-a", str(disk), path, "-"],
        capture_output=True,
        timeout=900,
        env=env,
    )
    if proc.returncode != 0:
        return {}
    out = {}
    with tarfile.open(fileobj=io.BytesIO(proc.stdout), mode="r:") as tar:
        for member in tar.getmembers():
            if member.isfile() and member.size < 2_000_000:
                handle = tar.extractfile(member)
                if handle:
                    out[member.name.lstrip("./")] = handle.read()
    return out


def linux_applications(disk: Path) -> list[dict]:
    """#4182/#4224: what a person sees in the desktop's application menu: each
    visible .desktop entry with the version and maintainer of the package that
    ships it (dpkg), plus applications installed outside dpkg (Thunderbird
    from Mozilla's tarball under /opt)."""
    try:
        status = run(
            ["virt-cat", "--format=qcow2", "-a", str(disk), "/var/lib/dpkg/status"], timeout=900
        )
    except RuntimeError:
        return []
    packages = {}
    for block in status.split("\n\n"):
        fields = dict(
            line.split(": ", 1)
            for line in block.splitlines()
            if ": " in line and not line.startswith(" ")
        )
        if fields.get("Status", "").endswith(" installed") and "Package" in fields:
            packages[fields["Package"].split(":")[0]] = (
                fields.get("Version", ""),
                re.sub(r"\s*<.*", "", fields.get("Maintainer", "")),
            )
    owner = {}
    for name, data in _tar(disk, "/var/lib/dpkg/info").items():
        if name.endswith(".list"):
            pkg = name.rsplit("/", 1)[-1][:-5].split(":")[0]
            for line in data.decode("utf-8", "replace").splitlines():
                if line.startswith("/usr/share/applications/") and line.endswith(".desktop"):
                    owner[line.rsplit("/", 1)[1]] = pkg
    apps, seen = [], set()
    for name, data in sorted(_tar(disk, "/usr/share/applications").items()):
        entry, section = {}, ""
        for line in data.decode("utf-8", "replace").splitlines():
            if line.startswith("["):
                section = line.strip()
            elif section == "[Desktop Entry]" and "=" in line:
                key, value = line.split("=", 1)
                entry.setdefault(key.strip(), value.strip())
        if (
            entry.get("Type") != "Application"
            or entry.get("NoDisplay", "").lower() == "true"
            or entry.get("Hidden", "").lower() == "true"
        ):
            continue
        only = entry.get("OnlyShowIn", "")
        if only and "XFCE" not in only.split(";"):
            continue
        label = entry.get("Name", "")[:200]
        pkg = owner.get(name.rsplit("/", 1)[-1], "")
        version, publisher = packages.get(pkg, ("", ""))
        if not label or label in seen:
            continue
        seen.add(label)
        apps.append(
            {"name": label, "version": version[:60], "publisher": publisher[:120], "key": pkg[:200]}
        )
    for name, data in _tar(disk, "/opt").items():
        if name.endswith("thunderbird/application.ini"):
            version = next(
                (
                    ln.split("=", 1)[1]
                    for ln in data.decode("utf-8", "replace").splitlines()
                    if ln.startswith("Version=")
                ),
                "",
            )
            for app in apps:
                if app["name"].startswith("Thunderbird"):
                    app.update(version=version[:60], publisher="Mozilla", key="thunderbird")
    apps.sort(key=lambda a: a["name"].lower())
    return apps[:MAX_APPS]


def image_sha256(disk: Path) -> str:
    sidecar = disk.with_name(disk.name + ".sha256")
    try:
        token = sidecar.read_text().split()[0].lower()
    except (OSError, IndexError):
        return ""
    return token if re.fullmatch(r"[0-9a-f]{64}", token) else ""


def build(route: str, image: str, disk: Path) -> dict:
    os_el = inspect(disk)
    windows = text(os_el, "name") == "windows"
    apps = applications(os_el)
    browsers = []
    if not windows and route == "linux-sandbox":
        # #4182: the desktop's menu, not every package; browsers by package.
        apps = linux_applications(disk) or apps
        for app in apps:
            hit = LINUX_BROWSERS.get(app["key"])
            if hit and not any(b["id"] == hit[0] for b in browsers):
                browsers.append({"id": hit[0], "label": hit[1], "version": app["version"]})
    for bid, label, pattern in BROWSERS:
        if any(b["id"] == bid for b in browsers):
            continue
        for app in apps:
            if pattern.search(app["key"]) or pattern.search(app["name"]):
                browsers.append({"id": bid, "label": label, "version": app["version"]})
                break
    office = any(
        re.search(r"microsoft office|office 16|home and business", a["name"], re.I) for a in apps
    )
    for app in apps:
        app.pop("key", None)
    version = (
        text(os_el, "build_id") or f"{text(os_el, 'major_version')}.{text(os_el, 'minor_version')}"
    )
    product = text(os_el, "product_name") or text(os_el, "distro")
    # Windows 11 keeps "Windows 10" in its ProductName; the build says which.
    if windows and product.startswith("Windows 10") and version.isdigit() and int(version) >= 22000:
        product = "Windows 11" + product[len("Windows 10") :]
    return {
        "version": 1,
        "route": route,
        "image": image,
        "disk": disk.name,
        "image_sha256": image_sha256(disk),
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "os": product,
        "os_version": version,
        "arch": text(os_el, "arch"),
        "locales": windows_locales(disk) if windows else linux_locales(disk),
        "software_sets": ["office" if office else "base"],
        "browsers": browsers,
        "applications": apps,
        "applications_truncated": len(apps) >= MAX_APPS,
        "hotfixes": hotfixes(disk) if windows else [],
    }


def write(inventory: dict, out: Path) -> Path:
    dest_dir = out / inventory["route"]
    dest_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    dest = dest_dir / f"{inventory['image']}.json"
    fd, tmp = tempfile.mkstemp(dir=dest_dir, prefix=".inv-")
    with os.fdopen(fd, "w") as fh:
        json.dump(inventory, fh, indent=1, sort_keys=True)
    os.chmod(tmp, 0o600)  # read by the readiness probe, which runs as root
    os.replace(tmp, dest)
    return dest


GOLDEN = Path(os.environ.get("WINDOWS_GOLDEN_DIR", "/var/dockge/sandbox/golden-images"))
KNOWN_IMAGES = (
    ("windows-sandbox", "win11", GOLDEN / "win11-sandbox.qcow2"),
    ("windows-sandbox", "win10", GOLDEN / "win10-sandbox.qcow2"),
    ("windows-sandbox", "server2025", GOLDEN / "server2025-sandbox.qcow2"),
    ("cape", "default", GOLDEN / "win11-cape.qcow2"),
    ("linux-sandbox", "default", Path("/var/lib/honeypot-sandbox/base/ubuntu-desktop.qcow2")),
    ("linux-sandbox", "default", Path("/var/lib/honeypot-sandbox/base/ubuntu-noble.qcow2")),
    ("linux-sandbox", "debian-arm64", Path("/var/lib/honeypot-sandbox/base/debian-arm64.qcow2")),
)


def current(route: str, image: str, disk: Path, out: Path) -> bool:
    try:
        data = json.loads((out / route / f"{image}.json").read_text())
    except (OSError, ValueError):
        return False
    sha = image_sha256(disk)
    if sha:
        return data.get("image_sha256") == sha
    try:
        generated = datetime.strptime(data.get("generated_at", ""), "%Y-%m-%dT%H:%M:%SZ").replace(
            tzinfo=UTC
        )
        return disk.stat().st_mtime <= generated.timestamp()
    except (OSError, ValueError):
        return False


def refresh(out: Path) -> int:
    """Inventories every known golden image whose inventory is missing or was
    read from another build. Called after an image is built or replaced
    (windows/golden-image-status.sh, prepare-linux-base.sh)."""
    rc = 0
    done = set()
    for route, image, disk in KNOWN_IMAGES:
        if (route, image) in done:
            continue  # the first installed image of a route/id wins (the desktop over the console image)
        if disk.is_file():
            done.add((route, image))
        if not disk.is_file() or current(route, image, disk, out):
            continue
        try:
            dest = write(build(route, image, disk), out)
            print(json.dumps({"refreshed": str(dest)}))
        except (RuntimeError, OSError, subprocess.SubprocessError) as exc:
            print(json.dumps({"failed": f"{route}/{image}", "reason": str(exc)[:300]}))
            rc = 1
    return rc


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument(
        "--refresh",
        action="store_true",
        help="inventory every known image whose inventory is missing or stale",
    )
    ap.add_argument("--route", choices=ROUTES)
    ap.add_argument("--image")
    ap.add_argument("--disk", type=Path)
    ap.add_argument("--out", type=Path, default=OUT)
    args = ap.parse_args(argv)
    if args.refresh:
        return refresh(args.out)
    if not (args.route and args.image and args.disk):
        ap.error("--route, --image and --disk (or --refresh)")
    if not IMAGE_RE.match(args.image):
        print("image id must be lowercase letters, digits and dashes", file=sys.stderr)
        return 2
    if not args.disk.is_file():
        print(f"{args.disk} is not a file", file=sys.stderr)
        return 2
    inventory = build(args.route, args.image, args.disk)
    dest = write(inventory, args.out)
    print(
        json.dumps(
            {
                "written": str(dest),
                "applications": len(inventory["applications"]),
                "hotfixes": len(inventory["hotfixes"]),
                "browsers": [b["id"] for b in inventory["browsers"]],
                "locales": inventory["locales"],
                "image_sha256": inventory["image_sha256"][:16],
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
