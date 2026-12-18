#!/usr/bin/env bash
# grow-desktop-disk.sh: give the installed desktop image a larger (thin) disk
# without a rebuild (#4182: a sandbox check reads a disk under 100 GB as a VM).
#
#   sudo grow-desktop-disk.sh [SIZE]          # default 120G
#
# Offline and guestfs-native (virt-resize expands the root partition and its
# ext4 to the new end of the disk; nothing runs inside the guest). The old image
# is kept under /var/lib/apiary-winsbx-build/image-backups/ first; the new one
# replaces it with a new .sha256 while the Linux worker lock is held, and the
# inventory is rewritten. The persona sidecar's disk size is updated to match.
set -euo pipefail
[[ ${EUID} -eq 0 ]] || {
  echo "Run as root" >&2; exit 1
}
size=${1:-120G}
[[ $size =~ ^[0-9]+G$ ]] || {
  echo "SIZE must look like 120G" >&2; exit 2
}
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
sandbox_dir=${SANDBOX_DIR:-$(cd -- "$here/.." && pwd)}
base_dir=/var/lib/honeypot-sandbox/base
image=$base_dir/ubuntu-desktop.qcow2
persona=$base_dir/ubuntu-desktop.persona.json
stamp=$(date -u +%Y%m%dT%H%M%SZ)
backup=/var/lib/apiary-winsbx-build/image-backups/ubuntu-desktop-pre-grow-$stamp
export LIBGUESTFS_BACKEND=direct
work=$(mktemp -d /var/lib/honeypot-sandbox/overlays/grow.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
install -d -m 0700 "$backup"
cp -a -- "$image" "$image.sha256" "$persona" "$backup/"
(cd "$backup" && sha256sum -c --quiet ubuntu-desktop.qcow2.sha256)
part=$(virt-filesystems --filesystems --long -a "$image" |
  awk 'NR == 1 {for (i = 1; i <= NF; i++) if ($i == "Size") c = i; next} $2 == "filesystem" && $3 == "ext4" && c {print $c, $1}' |
  sort -nr | awk 'NR == 1 {print $2}')
[[ $part == /dev/* ]] || {
  echo "no root filesystem found" >&2; exit 1
}
qemu-img create -q -f qcow2 -o cluster_size=65536 "$work/grown.qcow2" "$size"
virt-resize --quiet --expand "$part" "$image" "$work/grown.qcow2"
sha256sum "$work/grown.qcow2" | awk '{print $1"  ubuntu-desktop.qcow2"}' >"$work/grown.qcow2.sha256"
gb=${size%G}
jq --argjson gb "$gb" '.hardware.disk.size_gb = $gb' "$persona" >"$work/persona.json"
exec 8>/run/lock/honeypot-sandbox-worker.lock
flock 8
bash "$sandbox_dir/seal-linux-base.sh" unseal
install -m 0444 -o root -g root "$work/grown.qcow2" "$image.new"
mv -f -- "$image.new" "$image"
install -m 0444 -o root -g root "$work/grown.qcow2.sha256" "$image.sha256"
install -m 0444 -o root -g root "$work/persona.json" "$persona"
bash "$sandbox_dir/seal-linux-base.sh" seal
flock -u 8
python3 -I "$sandbox_dir/image-inventory.py" --route linux-sandbox --image default --disk "$image" >/dev/null || echo "image inventory not written" >&2
echo "grown to $size: $(cut -c1-16 "$image.sha256"); backup $backup"
