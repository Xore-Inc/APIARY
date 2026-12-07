#!/usr/bin/env python3
"""fetch-android-sdk.py: the official Android emulator, platform tools and the
AOSP Android 14 system image for the Android sandbox guest (#4182).

    fetch-android-sdk.py --out DIR [--provenance FILE]

Every package comes from Google's own SDK repository (dl.google.com): the
package list is read from Google's repository manifests over HTTPS, each
archive's size and SHA-1 are checked against the manifest entry, and the
SHA-256 of what was checked is recorded. Google publishes no detached
signature for SDK packages; the manifest's checksum fetched over TLS from
Google's own host is the integrity anchor (the same check sdkmanager makes).

Packages (pinned by path, channel and revision; a newer revision in the
manifest is reported, never taken silently):
  emulator                                stable channel
  platform-tools                          adb
  system-images;android-34;default;x86_64 the AOSP emulator image (no Google APIs)
  build-tools;35.0.0, platforms;android-34 only to build the benign test APK
"""

import argparse
import hashlib
import json
import re
import shutil
import subprocess
import sys
import urllib.request
import zipfile
from pathlib import Path

REPO = "https://dl.google.com/android/repository/"
MANIFESTS = {"main": REPO + "repository2-3.xml", "sysimg": REPO + "sys-img/android/sys-img2-4.xml"}
PACKAGES = [  # path, manifest, url prefix, revision, unpack dir under DIR, final name of the archive's top dir
    ("emulator", "main", REPO, "37.3.10", "", "emulator"),
    ("platform-tools", "main", REPO, "37.0.3", "", "platform-tools"),
    (
        "system-images;android-34;default;x86_64",
        "sysimg",
        REPO + "sys-img/android/",
        "4",
        "system-images/android-34/default",
        "x86_64",
    ),
    ("build-tools;35.0.0", "main", REPO, "35.0.0", "build-tools", "35.0.0"),
    ("platforms;android-34", "main", REPO, "3", "platforms", "android-34"),
]


def fetch(url: str) -> bytes:
    # only Google's SDK repository, over TLS
    if not url.startswith(REPO):
        raise SystemExit(f"refusing to fetch {url}: not under {REPO}")
    req = urllib.request.Request(url, headers={"User-Agent": "apiary-sandbox-build"})
    with urllib.request.urlopen(req, timeout=600) as resp:
        return resp.read()


def revision(body: str) -> str:
    rev = re.search(r"<revision>(.*?)</revision>", body, re.S)
    parts = re.findall(r"<(major|minor|micro)>(\d+)</", rev.group(1)) if rev else []
    return ".".join(v for _, v in parts)


def entry(manifest: str, path: str, want: str) -> dict:
    found = []
    for m in re.finditer(
        r'<remotePackage path="%s">(.*?)</remotePackage>' % re.escape(path), manifest, re.S
    ):
        body = m.group(1)
        chan = re.search(r'<channelRef ref="(channel-\d)"', body)
        if chan and chan.group(1) != "channel-0":
            continue
        for arc in re.findall(r"<archive>(.*?)</archive>", body, re.S):
            host = re.search(r"<host-os>(\w+)</host-os>", arc)
            if host and host.group(1) != "linux":
                continue
            found.append(
                {
                    "revision": revision(body),
                    "size": int(re.search(r"<size>(\d+)</size>", arc).group(1)),
                    "sha1": re.search(
                        r'<checksum type="sha1">([0-9a-f]{40})</checksum>', arc
                    ).group(1),
                    "url": re.search(r"<url>([^<]+)</url>", arc).group(1),
                }
            )
    match = [f for f in found if f["revision"] == want]
    if not match:
        raise SystemExit(
            f"{path} revision {want} is not in Google's manifest (stable: {[f['revision'] for f in found]})"
        )
    newer = sorted({f["revision"] for f in found} - {want})
    return {**match[0], "newer_in_manifest": newer}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--provenance", type=Path)
    ap.add_argument("--only", default="", help="comma list of package paths (default: all)")
    args = ap.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    dl = args.out / "dl"
    dl.mkdir(exist_ok=True)
    manifests = {k: fetch(u).decode("utf-8") for k, u in MANIFESTS.items()}
    record = []
    only = {p for p in args.only.split(",") if p}
    for path, man, prefix, want, unpack, final in PACKAGES:
        if only and path not in only:
            continue
        e = entry(manifests[man], path, want)
        target = dl / e["url"]
        if not target.exists() or target.stat().st_size != e["size"]:
            data = fetch(prefix + e["url"])
            target.write_bytes(data)
        data = target.read_bytes()
        if len(data) != e["size"] or hashlib.sha1(data).hexdigest() != e["sha1"]:  # noqa: S324 - Google's repository manifest publishes only SHA-1
            target.unlink()
            raise SystemExit(f"{path}: size or SHA-1 does not match Google's manifest; deleted")
        sha256 = hashlib.sha256(data).hexdigest()
        dest = args.out / unpack if unpack else args.out
        dest.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(target) as z:
            tops = set()
            for info in z.infolist():
                name = Path(info.filename)
                if name.is_absolute() or ".." in name.parts:
                    raise SystemExit(f"{path}: unsafe path in archive: {info.filename}")
                tops.add(name.parts[0])
        if len(tops) != 1:
            raise SystemExit(
                f"{path}: expected one top directory in the archive, found {sorted(tops)}"
            )
        top = tops.pop()
        if (dest / final).exists():
            shutil.rmtree(dest / final)
        # Info-ZIP keeps the archive's symlinks and modes (the emulator's libraries need both).
        subprocess.run(["unzip", "-q", "-o", str(target), "-d", str(dest)], check=True)
        if top != final:
            (dest / top).rename(dest / final)
        record.append(
            {
                "package": path,
                "revision": e["revision"],
                "url": prefix + e["url"],
                "size": e["size"],
                "sha1_manifest": e["sha1"],
                "sha1_checked": True,
                "sha256": sha256,
                "newer_in_manifest": e["newer_in_manifest"],
            }
        )
        print(f"{path} {e['revision']}: SHA-1 matches Google's manifest, sha256 {sha256[:16]}")
    if args.provenance:
        args.provenance.write_text(
            json.dumps({"manifests": MANIFESTS, "packages": record}, indent=1) + "\n"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
