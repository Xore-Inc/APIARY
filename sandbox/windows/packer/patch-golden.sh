#!/usr/bin/env bash
# patch-golden.sh: carry runner-side guest changes into an existing, activated
# golden image without a rebuild (#4227). Offline only; the activation and the
# hardware identity are untouched.
#
#   sudo patch-golden.sh <golden.qcow2> <out.qcow2>
#
# What it writes into a copy of the image:
#   * C:\Analysis\orchestrator.ps1 from 11-detonation-orchestrator.ps1 (the
#     in-guest orchestrator the at-logon task runs);
#   * the default app associations (Edge for web links, Acrobat for PDF) and the
#     policy that applies them at logon (as 21-vm-artifact-cleanup.ps1 does in a
#     fresh build; they only reach a profile that does not exist yet);
#   * the Edge policies of edge-policies.reg (#4320: no first run, no download
#     prompt, no SmartScreen on downloads), the same list 05-offline-software.ps1
#     sets in a fresh build;
# then converts the result to <out.qcow2> (+ .sha256, 0400). The persona's
# profile exists already, so the one step the policy cannot do, pressing
# "Always" on Windows' first link chooser, is prime-default-browser.py (#4296),
# run on <out.qcow2> next. The caller then installs the result
# (docs/sandbox/windows/golden-image-rebuild.md, "Patching").
set -euo pipefail
[[ ${EUID} -eq 0 ]] || { echo "run as root" >&2; exit 1; }
golden=${1:?golden image}
out=${2:?output image}
[[ ! -e $out ]] || { echo "$out exists" >&2; exit 1; }
dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
export LIBGUESTFS_BACKEND=direct
work=$(mktemp -d "$(dirname "$out")/patch-XXXXXX")
trap 'rm -rf "$work"' EXIT

python3 -I - "$dir/scripts/11-detonation-orchestrator.ps1" "$work/orchestrator.ps1" <<'EOF'
import sys
text = open(sys.argv[1], encoding="utf-8").read()
start = text.index("$orchestrator = @'") + len("$orchestrator = @'")
body = text[start:text.index("\n'@", start)].lstrip("\r\n")
open(sys.argv[2], "w", encoding="utf-8-sig", newline="\r\n").write(body + "\n")
EOF
cat > "$work/DefaultAssociations.xml" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<DefaultAssociations>
  <Association Identifier=".htm" ProgId="MSEdgeHTM" ApplicationName="Microsoft Edge" />
  <Association Identifier=".html" ProgId="MSEdgeHTM" ApplicationName="Microsoft Edge" />
  <Association Identifier="http" ProgId="MSEdgeHTM" ApplicationName="Microsoft Edge" />
  <Association Identifier="https" ProgId="MSEdgeHTM" ApplicationName="Microsoft Edge" />
  <Association Identifier=".pdf" ProgId="Acrobat.Document.DC" ApplicationName="Adobe Acrobat Reader" />
</DefaultAssociations>
EOF
cat > "$work/policy.reg" <<'EOF'
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\SOFTWARE\Policies\Microsoft\Windows\System]
"DefaultAssociationsConfiguration"="C:\\ProgramData\\Microsoft\\DefaultAssociations.xml"
EOF

qemu-img create -q -f qcow2 -F qcow2 -b "$(readlink -f "$golden")" "$work/overlay.qcow2"
virt-copy-in -a "$work/overlay.qcow2" "$work/orchestrator.ps1" /Analysis
virt-copy-in -a "$work/overlay.qcow2" "$work/DefaultAssociations.xml" /ProgramData/Microsoft
virt-win-reg --merge "$work/overlay.qcow2" "$work/policy.reg"
virt-win-reg --merge "$work/overlay.qcow2" "$dir/edge-policies.reg"
qemu-img convert -O qcow2 "$work/overlay.qcow2" "$out"
(cd "$(dirname "$out")" && sha256sum "$(basename "$out")" > "$out.sha256")
chmod 0400 "$out" "$out.sha256"
echo "patched: $out $(cut -c1-16 "$out.sha256")"
