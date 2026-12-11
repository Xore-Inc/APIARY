#!/usr/bin/env bash
# seal-linux-base.sh — keep the Linux sandbox base image read-only (#4047).
#
# The base (ubuntu-noble.qcow2) and the direct-boot kernel/initrd under
# /var/lib/honeypot-sandbox/base are root-owned, 0444, labelled
# virt_content_t, and sit on a read-only bind mount of their own directory
# (honeypot-sandbox-base.mount). QEMU only ever opens the base read-only as
# the backing file of a per-job overlay; this makes the file itself
# unchangeable too, by anything on the host short of unsealing it.
#
# Why not `chattr +i`: tested on EL10 / libvirt 12.5 (2026-11-29). libvirt
# relabels every image in the backing chain and takes a metadata lock by
# opening each one read-write; on an immutable file both fail with EPERM and
# the guest never starts. On a read-only mount the same calls fail with
# EROFS, which libvirt treats as "cannot relabel, use as is", so the label
# must already be right (the fcontext rule below).
#
# Usage:
#   sudo seal-linux-base.sh seal     # set owner/mode/label, mount read-only
#   sudo seal-linux-base.sh unseal   # unmount, for prepare-linux-base.sh / extract-linux-boot.sh
#   sudo seal-linux-base.sh status   # exit 0 only when sealed

set -euo pipefail

[[ ${EUID} -eq 0 ]] || {
  echo "Run as root" >&2; exit 1
}
base_dir=/var/lib/honeypot-sandbox/base
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
unit=$(systemd-escape -p --suffix=mount "$base_dir")
files=()
# #4182: the desktop image (linux-desktop/build-desktop-image.sh) with its hash
# and persona sidecars, and the older headless image with its direct-boot
# kernel; whichever of the two is installed.
for f in ubuntu-desktop.qcow2 ubuntu-desktop.qcow2.sha256 ubuntu-desktop.persona.json; do
  [[ -e $base_dir/$f ]] && files+=("$base_dir/$f")
done
# #4182: the Debian ARM guest (linux-arm/build-debian-arm-image.sh), when installed.
for f in debian-arm64.qcow2 debian-arm64.qcow2.sha256 debian-arm64.persona.json debian-arm64.provenance.txt; do
  [[ -e $base_dir/$f ]] && files+=("$base_dir/$f")
done
if [[ -e $base_dir/ubuntu-noble.qcow2 ]] || ((${#files[@]} == 0)); then
  files+=("$base_dir/ubuntu-noble.qcow2" "$base_dir/boot/vmlinuz" "$base_dir/boot/initrd.img" "$base_dir/boot/version")
fi

mounted_ro() {
  [[ $(findmnt -n -o TARGET --mountpoint "$base_dir" 2>/dev/null) == "$base_dir" ]] &&
    [[ ,$(findmnt -n -o OPTIONS --mountpoint "$base_dir"), == *,ro,* ]]
}

seal() {
  if mounted_ro; then
    systemctl stop "$unit" 2>/dev/null || umount "$base_dir"
  fi
  local file
  for file in "${files[@]}"; do
    [[ -f $file ]] || {
      echo "missing $file" >&2; exit 1
    }
    chown root:root "$file"
    setfacl -b "$file"
    chmod 0444 "$file"
  done
  local contexts
  contexts=$(semanage fcontext -l)
  if ! grep -qF "$base_dir(/.*)?" <<<"$contexts"; then
    semanage fcontext -a -t virt_content_t "$base_dir(/.*)?"
  fi
  restorecon -RF "$base_dir"
  install -m 0644 -o root -g root "$script_dir/honeypot-sandbox-base.mount" "/etc/systemd/system/$unit"
  systemctl daemon-reload
  systemctl enable --now "$unit" >/dev/null
  mounted_ro || {
    echo "$base_dir is not mounted read-only after sealing" >&2; exit 1
  }
  echo "sealed: $base_dir read-only, files root:root 0444 virt_content_t"
}

unseal() {
  if [[ $(findmnt -n -o TARGET --mountpoint "$base_dir" 2>/dev/null) == "$base_dir" ]]; then
    systemctl stop "$unit" 2>/dev/null || umount "$base_dir"
  fi
  echo "unsealed: $base_dir writable until the next seal"
}

status() {
  local ok=0 file
  if mounted_ro; then echo "PASS: $base_dir is a read-only mount"; else
    echo "FAIL: $base_dir is a read-only mount"
    ok=1
  fi
  for file in "${files[@]}"; do
    if [[ $(stat -c '%u %a' -- "$file" 2>/dev/null) == "0 444" ]]; then
      echo "PASS: $file is root-owned 0444"
    else
      echo "FAIL: $file is root-owned 0444"
      ok=1
    fi
  done
  return $ok
}

case "${1:-}" in
  seal) seal ;;
  unseal) unseal ;;
  status) status ;;
  *)
    echo "Usage: $0 <seal|unseal|status>" >&2; exit 2
    ;;
esac
