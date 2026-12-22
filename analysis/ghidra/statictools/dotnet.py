"""C# source and metadata of a .NET program, decompiled by ILSpy (#3564).

Ghidra reads .NET as native code: it finds the method names, but neither types
nor a readable body, nor the strings of the program, which live in a heap of
their own. ILSpy reads all of it from the metadata. Nothing is executed. The
declarations of the system libraries are in the image; a reference to anything
else is not looked for, and what needed it stays visible in the source.
"""

import json
import os
import re
import struct
import subprocess
import tempfile

ILSPY = "ilspycmd"
TIMEOUT = int(os.environ.get("ILSPY_TIMEOUT", "300"))
# The whole result travels in one document; a program past this is cut, and
# source_size says how much there was.
MAX_SOURCE = 2 * 1024 * 1024
MAX_TYPES = 500
MAX_RESOURCES = 200
MAX_REFERENCES = 200
REFERENCES = [f"/app/dotnet-refs/{k}" for k in ("core", "framework")]
# The host program of a single-file application carries this marker, preceded
# by the offset of the files packed into it (0 when nothing is).
BUNDLE_MARK = bytes.fromhex("8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae")

NOT_DOTNET = "not a .NET program"


def managed(data: bytes) -> bool:
    """Whether a PE carries a CLR header."""
    try:
        pe = struct.unpack_from("<I", data, 0x3C)[0]
        if data[:2] != b"MZ" or data[pe : pe + 4] != b"PE\0\0":
            return False
        directories = pe + 24 + (112 if struct.unpack_from("<H", data, pe + 24)[0] == 0x20B else 96)
        count = struct.unpack_from("<I", data, directories - 4)[0]
        return count > 14 and struct.unpack_from("<I", data, directories + 14 * 8)[0] != 0
    except struct.error:
        return False


def bundled(data: bytes) -> bool:
    at = data.find(BUNDLE_MARK)
    return at >= 8 and any(data[at - 8 : at])


def _ilspy(*args: str) -> subprocess.CompletedProcess:
    # Program names decide file names only with -o, which is never used here.
    return subprocess.run(
        [ILSPY, "--disable-updatecheck", *(f"--referencepath={d}" for d in REFERENCES), *args],
        capture_output=True,
        timeout=TIMEOUT,
        text=True,
        errors="replace",
        env={**os.environ, "HOME": tempfile.gettempdir()},
    )


def _output(*args: str) -> str:
    """The tool's answer. Raises when it gave none: a partly failed run still
    prints what it could, and marks the rest in the source."""
    run = _ilspy(*args)
    if run.returncode != 0 and not run.stdout.strip():
        raise RuntimeError(f"ilspycmd exited {run.returncode}: {(run.stderr or '').strip()[:500]}")
    return run.stdout


def version() -> str:
    try:
        return " ".join(_ilspy("--version").stdout.split())
    except (OSError, subprocess.TimeoutExpired):
        return "missing"


def decompile(data: bytes) -> dict:
    single_file = not managed(data) and bundled(data)
    if not managed(data) and not single_file:
        return {"unsupported": NOT_DOTNET}
    with tempfile.TemporaryDirectory(prefix="dotnet-") as work:
        sample = os.path.join(work, "sample.exe")
        with open(sample, "wb") as f:
            f.write(data)
        chosen, entry = [], None
        if single_file:
            # Asked without a name, the tool lists the managed files inside.
            listing = _ilspy("-l", "c", sample).stderr
            names = re.findall(r"^\s+(\S.*?)(\s+\(entry point\))?$", listing, re.M)
            entry = next((n for n, main in names if main), names[0][0] if names else None)
            if entry is None:
                raise RuntimeError(f"single-file bundle not read: {listing.strip()[:300]}")
            chosen = [f"--bundle-entry={entry}"]
        source = _output(*chosen, sample)
        types = [
            line.split(" ", 1)
            for line in _output(*chosen, "-l", "cisde", sample).splitlines()
            if " " in line
        ]
        resources = [
            r.strip()
            for r in _output(*chosen, "--list-resources", sample).splitlines()
            if r.strip()
        ]
        table = json.loads(_output(*chosen, "--dump-table", "AssemblyRef", "--json", sample))
    # What the compiler generates for lambdas and async methods is in the
    # source already, under the method it belongs to.
    types = [{"kind": k.lower(), "name": n[:300]} for k, n in types if "<" not in n]
    references = [
        f"{r.get('Name', '?')} {r.get('Version', '')}".strip()[:300]
        for r in table.get("rows") or []
    ]
    imports = re.findall(r'\[DllImport\("([^"\n]{1,200})"', source)
    encoded = source.encode()
    return {
        "bundle_entry": entry,
        "types": types[:MAX_TYPES],
        "types_total": len(types),
        "references": references[:MAX_REFERENCES],
        "references_total": len(references),
        "resources": [r[:300] for r in resources[:MAX_RESOURCES]],
        "resources_total": len(resources),
        "native_libraries": sorted(set(imports))[:MAX_REFERENCES],
        "source": encoded[:MAX_SOURCE].decode(errors="ignore"),
        "source_size": len(encoded),
        "source_truncated": len(encoded) > MAX_SOURCE,
        # ILSpy leaves this where a method could not be decompiled.
        "methods_failed": source.count("Error decompiling"),
    }
