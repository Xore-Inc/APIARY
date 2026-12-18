"""Replace bundled Ghidra jars with patched Maven Central releases (#4574).

Reads maven-jars.list (see its header) and swaps each jar. Some launchers name
their libraries by file name, so those references follow: the Class-Path-*
attributes of the yajsw launcher jars, the GhidraServer classpath fragment
(included by server/server.conf) and each module's Module.manifest.
Build-time only; the image does not keep it.
"""

import hashlib
import re
import sys
import time
import urllib.request
import zipfile
from pathlib import Path

CENTRAL = "https://repo1.maven.org/maven2"
MANIFEST = "META-INF/MANIFEST.MF"
COORDINATE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*")


def download(url: str, attempts: int = 4) -> bytes:
    for attempt in range(1, attempts + 1):
        try:
            with urllib.request.urlopen(url, timeout=120) as response:
                return response.read()
        except OSError as error:
            if attempt == attempts:
                raise
            print(f"{url}: {error}, retrying")
            time.sleep(5 * attempt)
    raise AssertionError("unreachable")


def replace(root: Path, line: str) -> tuple[Path, Path]:
    sha256, directory, coordinate, *previous = line.split()
    group, artifact, version = coordinate.split(":")
    lib = root / directory
    old_artifact = previous[0] if previous else artifact
    # the URL and the glob are built from these, so they stay plain names
    if not all(COORDINATE.fullmatch(part) for part in (group, artifact, version, old_artifact)):
        sys.exit(f"{line}: unexpected characters in the coordinate")
    old = list(lib.glob(f"{old_artifact}-[0-9]*.jar"))
    if len(old) != 1:
        sys.exit(f"{lib}: expected one {old_artifact}-*.jar, found {old}")
    new = lib / f"{artifact}-{version}.jar"
    url = f"{CENTRAL}/{group.replace('.', '/')}/{artifact}/{version}/{new.name}"
    data = download(url)
    if hashlib.sha256(data).hexdigest() != sha256:
        sys.exit(f"{new.name}: sha256 mismatch")
    old[0].unlink()
    new.write_bytes(data)
    print(f"{old[0].relative_to(root)} -> {new.name}")
    return old[0], new


def unfold(text: str) -> list[str]:
    lines: list[str] = []
    for raw in text.replace("\r\n", "\n").split("\n"):
        if raw.startswith(" ") and lines:
            lines[-1] += raw[1:]
        elif raw:
            lines.append(raw)
    return lines


def fold(line: str) -> str:
    data = line.encode()
    parts = [data[:72]] + [b" " + data[i : i + 71] for i in range(72, len(data), 71)]
    return "".join(part.decode() + "\r\n" for part in parts)


def rename(base: Path, entry: str, renames: dict[Path, Path]) -> str:
    """Map a launcher's relative jar path to the replacement's, by location."""
    new = renames.get((base / entry).resolve())
    return entry if new is None else entry.rpartition("/")[0] + "/" + new.name


def rewrite_text(path: Path, base: Path, renames: dict[Path, Path]) -> None:
    """Rewrite jar paths that a text file names relative to base."""
    text = path.read_text()
    updated = text
    for old, new in renames.items():
        if old.is_relative_to(base):
            relative = old.relative_to(base)
            updated = updated.replace(str(relative), str(relative.with_name(new.name)))
    if updated != text:
        path.write_text(updated)
        print(f"{path}: rewrote jar names")


def rewrite_manifest(jar: Path, renames: dict[Path, Path]) -> None:
    with zipfile.ZipFile(jar) as source:
        if any(n.endswith((".SF", ".RSA", ".DSA", ".EC")) for n in source.namelist()):
            sys.exit(f"{jar}: signed jar, refusing to rewrite")
        lines = unfold(source.read(MANIFEST).decode())
        changed = []
        for i, line in enumerate(lines):
            if line.startswith("Class-Path"):
                key, value = line.split(":", 1)
                names = value.split()
                updated = [rename(jar.parent, n, renames) for n in names]
                if updated != names:
                    lines[i] = f"{key}: {' '.join(updated)}"
                    changed.append(key)
        if not changed:
            return
        manifest = "".join(fold(line) for line in lines) + "\r\n"
        temp = jar.with_suffix(".tmp")
        with zipfile.ZipFile(temp, "w") as target:
            for info in source.infolist():
                body = manifest.encode() if info.filename == MANIFEST else source.read(info)
                target.writestr(info, body)
    temp.replace(jar)
    print(f"{jar.name}: rewrote {', '.join(changed)}")


def main() -> None:
    root, listing = Path(sys.argv[1]), Path(sys.argv[2])
    entries = [
        line
        for line in listing.read_text().splitlines()
        if line.strip() and not line.startswith("#")
    ]
    renames = dict(replace(root.resolve(), line) for line in entries)
    for jar in root.glob("Ghidra/Features/GhidraServer/data/yajsw-*/wrapper*.jar"):
        rewrite_manifest(jar, renames)
    for frag in root.glob("Ghidra/Features/GhidraServer/data/classpath.frag"):
        rewrite_text(frag, root.resolve(), renames)
    for manifest in root.glob("Ghidra/*/*/Module.manifest"):
        rewrite_text(manifest, manifest.parent.resolve(), renames)


if __name__ == "__main__":
    main()
