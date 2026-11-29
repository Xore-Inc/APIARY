#!/usr/bin/env bash
set -euo pipefail

[[ ${EUID} -eq 0 ]] || { echo "Run as root" >&2; exit 1; }

root_dir=/var/lib/honeypot-sandbox
base=${1:-${SANDBOX_LINUX_BASE:-$root_dir/base/ubuntu-noble.qcow2}}
boot_dir="$root_dir/base/boot"
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

[[ -r $base ]] || { echo "Missing sandbox base image: $base" >&2; exit 1; }

kernel_name=$(
  virt-ls -a "$base" /boot |
    awk '/^vmlinuz-[0-9]/{print}' |
    sort -V |
    tail -n 1
)
[[ -n $kernel_name ]] || { echo "No Linux kernel found in $base" >&2; exit 1; }
initrd_name="initrd.img-${kernel_name#vmlinuz-}"

# #4047: the base directory is normally a read-only mount (seal-linux-base.sh).
# Nothing to write when the extracted kernel already matches the image; else
# unseal for the write and seal again afterwards.
if [[ -f $boot_dir/vmlinuz && -f $boot_dir/initrd.img &&
      $(cat "$boot_dir/version" 2>/dev/null) == "$kernel_name" ]]; then
  echo "Direct-boot kernel already extracted: $kernel_name"
  exit 0
fi
resealed=false
if bash "$script_dir/seal-linux-base.sh" status >/dev/null 2>&1; then
  bash "$script_dir/seal-linux-base.sh" unseal
  resealed=true
fi
work=$(mktemp -d "$root_dir/base/.boot-extract.XXXXXX")
trap 'rm -rf -- "$work"' EXIT

virt-copy-out --ro -a "$base" \
  "/boot/$kernel_name" "/boot/$initrd_name" "$work"

install -d -m 0755 -o root -g root "$boot_dir"
install -m 0644 -o root -g root "$work/$kernel_name" "$boot_dir/vmlinuz"
install -m 0644 -o root -g root "$work/$initrd_name" "$boot_dir/initrd.img"
printf '%s\n' "$kernel_name" >"$boot_dir/version"
chmod 0644 "$boot_dir/version"

echo "Extracted direct-boot kernel: $kernel_name"
if $resealed; then
  rm -rf -- "$work"
  bash "$script_dir/seal-linux-base.sh" seal
fi
