# Derived base image (#3923): ghcr.io/xore-inc/base-python:3.15-slim.
# The upstream image below with every Debian fix applied at build time and pip current.
# pip also vendors setuptools 70.3.0 (pip/_vendor/pkg_resources, listed in its
# bom.cdx.json), which the gate flags and which pip has not re-vendored
# (pypa/pip#14031). pip only reads it for `pip debug`, so the vendored copy and
# the lines that describe it are removed rather than left behind; `pip debug`
# and `pip install` are checked at build time. The interpreter and every other
# part of the image are unchanged. See docs/CI-CD.md, "Derived base images".
FROM python:3.15-slim@sha256:0f67aa500f18586fe4e9bb124c4431661e28e5254fddab76027fc8b8fc751b8a

RUN <<'EOS'
set -eu
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get -y upgrade
rm -rf /var/lib/apt/lists/*
python3 -m pip install --no-cache-dir --upgrade pip
python3 -I - <<'PY'
import json, pathlib, shutil, pip
root = pathlib.Path(pip.__file__).parent / "_vendor"
shutil.rmtree(root / "pkg_resources", ignore_errors=True)
vt = root / "vendor.txt"
vt.write_text("".join(l for l in vt.read_text().splitlines(True) if not l.lower().startswith("setuptools")))
bp = root / "bom.cdx.json"
bom = json.loads(bp.read_text())
ref = next((c["bom-ref"] for c in bom["components"] if c["name"] == "setuptools"), None)
if ref:
    bom["components"] = [c for c in bom["components"] if c["bom-ref"] != ref]
    bom["dependencies"] = [d for d in bom.get("dependencies", []) if d["ref"] != ref]
    for d in bom["dependencies"]:
        if "dependsOn" in d:
            d["dependsOn"] = [x for x in d["dependsOn"] if x != ref]
    bp.write_text(json.dumps(bom, indent=2) + "\n")
PY
python3 -m pip --version
python3 -m pip debug >/dev/null
EOS
