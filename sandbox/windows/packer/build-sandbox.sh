#!/usr/bin/env bash
# build-sandbox.sh: build the win11-sandbox golden image candidate (#3018, #4182).
#
#   sudo build-sandbox.sh <iso sha256> [persona seed] [max attempts]
#
# Runs on the build host as root, from a copy of sandbox/windows/packer (and
# sandbox/cape/packer/scripts for 01-hardening.ps1) under the build root. Needs:
#   $BUILD_ROOT/offline/       fetch-offline-cache.sh (verified cache)
#   $BUILD_ROOT/pxe/           the PXE chain for this ISO (prepare-pxe.sh, as for CAPE)
#   /etc/apiary/winsbx-guest-password   root 0600, 24 letters/digits (sandbox-only)
#   /etc/apiary/windows-licenses        root 0600, `office2019 = <key>` line
# Writes $BUILD_ROOT/win11-sandbox-<ts>.qcow2 (+ .sha256), 0400. Never prints
# the password or the key: both reach Packer through the environment and a
# root-only file it uploads.
set -euo pipefail
checksum="${1:?usage: build-sandbox.sh <iso sha256> [seed] [attempts]}"
seed="${2:-4182}"
max_attempts="${3:-2}"
dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ ${EUID} -eq 0 ]] || { echo "run as root" >&2; exit 1; }
build_root="${BUILD_ROOT:-/var/lib/apiary-winsbx-build}"
password_file="${PASSWORD_FILE:-/etc/apiary/winsbx-guest-password}"
licence_file="${LICENCE_FILE:-/etc/apiary/windows-licenses}"
vm_name=win11-sandbox
qmp_sock=/tmp/win11-sandbox-qmp.sock

for f in "$password_file" "$licence_file"; do
  [[ -f $f && $(stat -c '%u %a' "$f") == "0 600" ]] || { echo "need $f, root-owned, mode 0600" >&2; exit 1; }
done
PKR_VAR_guest_password=$(head -n1 "$password_file")
[[ $PKR_VAR_guest_password =~ ^[A-Za-z0-9]{16,64}$ ]] || { echo "$password_file must hold 16-64 letters/digits" >&2; exit 1; }
export PKR_VAR_guest_password

# The Office key, by shape only, into the root-only upload folder.
install -d -m 0700 "$build_root/keys"
umask 077
awk -F'=' '{k=$1; gsub(/[ \t]/,"",k); v=$2; gsub(/[ \t\r]/,"",v); if (k=="office2019") print v}' "$licence_file" > "$build_root/keys/office2019.txt"
grep -Eq '^[A-Z0-9]{5}(-[A-Z0-9]{5}){4}$' "$build_root/keys/office2019.txt" || { rm -f "$build_root/keys/office2019.txt"; echo "office2019 entry missing or malformed" >&2; exit 1; }

# The persona (deterministic for the seed) and the identity variables.
persona="$build_root/persona"
rm -rf "$persona"
python3 -I "$dir/../../realism/generate_persona.py" --seed "$seed" --os win11 --out "$persona" >/dev/null
read_json() { python3 -I -c "import json,sys; p=json.load(open(sys.argv[1])); print(eval(sys.argv[2], {}, {'p': p}))" "$persona/persona.json" "$1"; }
export PKR_VAR_guest_user=$(read_json 'p["user"]["username"]')
export PKR_VAR_display_name=$(read_json 'p["user"]["display_name"]')
export PKR_VAR_organisation=$(read_json 'p["organisation"]["name"]')
export PKR_VAR_hostname=$(read_json 'p["hostname"]')
export PKR_VAR_timezone=$(read_json 'p["timezone"]')
export PKR_VAR_title=$(read_json 'p["user"]["title"]')
export PKR_VAR_build_root="$build_root" PKR_VAR_persona_dir="$persona"
[[ -x /usr/libexec/qemu-kvm ]] && export PKR_VAR_qemu_binary=/usr/libexec/qemu-kvm
for pair in /usr/share/edk2/ovmf/OVMF_CODE.fd:/usr/share/edk2/ovmf/OVMF_VARS.fd /usr/share/OVMF/OVMF_CODE_4M.fd:/usr/share/OVMF/OVMF_VARS_4M.fd; do
  code=${pair%%:*} vars=${pair#*:}
  if [[ -f $code && -f $vars ]]; then export PKR_VAR_efi_firmware_code="$code" PKR_VAR_efi_firmware_vars="$vars"; break; fi
done
# The build CD: the offline cache under \offline and the Office image's contents
# at the root (05-offline-software.ps1 looks for both).
office_img="${OFFICE_IMG:-/var/dockge/sandbox/isos/HomeBusiness2019Retail.img}"
if [[ ! -d $build_root/cdroot/Office/Data || ! -f $build_root/cdroot/offline/provenance.tsv ]]; then
  rm -rf "$build_root/cdroot"; install -d -m 0700 "$build_root/cdroot/offline"
  cp -a "$build_root/offline/." "$build_root/cdroot/offline/"
  mnt=$(mktemp -d); mount -o loop,ro "$office_img" "$mnt"; cp -a "$mnt/." "$build_root/cdroot/"; umount "$mnt"; rmdir "$mnt"
fi
export TMPDIR="$build_root/tmp"; install -d -m 0700 "$TMPDIR"
for need in "$build_root/cdroot/offline/provenance.tsv" "$build_root/cdroot/Office/Data" "$build_root/pxe/ipxe.efi" "$build_root/pxe/wimboot" "$build_root/pxe/boot.wim"; do
  [[ -e $need ]] || { echo "missing $need" >&2; exit 1; }
done

cd "$dir"
attempt=1
while (( attempt <= max_attempts )); do
  echo "=== build-sandbox: attempt $attempt/$max_attempts $(date -u +%FT%TZ) persona seed $seed ==="
  rm -f "$qmp_sock"; rm -rf "$build_root/out"
  ( for _ in $(seq 1 120); do [[ -S $qmp_sock ]] && break; sleep 1; done
    [[ -S $qmp_sock ]] && python3 "$build_root/pxe/unplug-pxe-after-delay.sh" "$qmp_sock" 120 ide1-cd0 ) &
  unplug=$!
  ok=1
  packer build -var "iso_checksum=sha256:${checksum#sha256:}" "$dir/win11-sandbox.pkr.hcl" 2>&1 | tee -a "$build_root/logs/packer-build.log" || ok=0
  kill "$unplug" 2>/dev/null || true; wait "$unplug" 2>/dev/null || true
  if (( ok )) && [[ -f $build_root/out/$vm_name.qcow2 ]]; then
    final="$build_root/$vm_name-$(date -u +%Y%m%dT%H%M%SZ).qcow2"
    mv -n "$build_root/out/$vm_name.qcow2" "$final"
    rm -rf "$build_root/out"
    (cd "$build_root" && sha256sum "$(basename "$final")" > "$final.sha256")
    chmod 0400 "$final" "$final.sha256"
    rm -f "$build_root/keys/office2019.txt"
    echo "=== build-sandbox: built $final ==="
    exit 0
  fi
  attempt=$((attempt + 1))
done
rm -f "$build_root/keys/office2019.txt"
echo "=== build-sandbox: all attempts failed ===" >&2
exit 1
