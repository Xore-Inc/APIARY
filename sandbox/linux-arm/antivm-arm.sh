#!/usr/bin/env bash
# antivm-arm.sh: the Debian ARM guest's anti-VM check (#4182), the arm64 side of
# linux-desktop/antivm/antivm-compare.sh. Benign and offline: a throwaway overlay
# of the sealed image gets antivm-check.sh and a oneshot unit (guestfs file
# operations only; nothing of the arm64 image runs on the host), boots without a
# NIC once with QEMU's defaults (render-arm-domain.py --plain) and once with the
# persona's identity, and the two reports land in OUT_DIR.
#
#   sudo antivm-arm.sh OUT_DIR
set -euo pipefail
[[ ${EUID} -eq 0 ]] || {
  echo "Run as root" >&2; exit 1
}
out=${1:?usage: antivm-arm.sh OUT_DIR}
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
base=${SANDBOX_LINUX_ARM_BASE:-/var/lib/honeypot-sandbox/base/debian-arm64.qcow2}
persona=${base%.qcow2}.persona.json
check=$here/../linux-desktop/antivm/antivm-check.sh
work=$(mktemp -d /var/lib/honeypot-sandbox/overlays/antivm-arm.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
setfacl -m u:qemu:x "$work"
install -d -m 0700 "$out"
export LIBGUESTFS_BACKEND=${LIBGUESTFS_BACKEND:-direct}
for identity in plain persona; do
  disk="$work/$identity.qcow2"
  qemu-img create -q -f qcow2 -F qcow2 -b "$base" "$disk"
  virt-customize -q -a "$disk" --no-network \
    --copy-in "$check:/usr/local/sbin" \
    --write '/etc/systemd/system/antivm.service:[Unit]
After=multi-user.target
[Service]
Type=oneshot
ExecStart=/bin/bash -c "sleep 10; /bin/bash /usr/local/sbin/antivm-check.sh > /var/tmp/antivm.txt 2>&1; systemctl poweroff"
[Install]
WantedBy=multi-user.target
' --link /etc/systemd/system/antivm.service:/etc/systemd/system/multi-user.target.wants/antivm.service
  chown root:qemu "$disk"
  setfacl -m u:qemu:rw "$disk"
  name="arm-antivm-$identity-$$"
  args=(--persona "$persona" --name "$name" --disk "$disk" --network none --console "$work/$identity-console.log"
    --type0-file /usr/local/share/apiary-sandbox/smbios/debian-arm64-type0.bin)
  [[ $identity == plain ]] && args+=(--plain)
  touch "$work/$identity-console.log"
  setfacl -m u:qemu:rw "$work/$identity-console.log"
  python3 -I "$here/render-arm-domain.py" "${args[@]}" >"$work/$identity.xml"
  cp "$work/$identity.xml" "$out/domain-$identity.xml"
  virsh create "$work/$identity.xml" >/dev/null
  deadline=$((SECONDS + 900))
  while virsh domstate "$name" >/dev/null 2>&1 && ((SECONDS < deadline)); do sleep 5; done
  virsh destroy "$name" >/dev/null 2>&1 || true
  rm -f "/var/lib/libvirt/qemu/nvram/${name}_VARS.fd"
  virt-cat -a "$disk" /var/tmp/antivm.txt >"$out/antivm-$identity.txt" || echo "no report from the $identity guest" >"$out/antivm-$identity.txt"
  echo "== $identity: $(grep SUMMARY "$out/antivm-$identity.txt")"
done
