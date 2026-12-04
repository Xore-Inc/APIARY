#!/usr/bin/env bash
# antivm-compare.sh: the desktop image's anti-VM check, before and after its
# hardware identity (#4182). Benign and offline: a throwaway overlay of the
# sealed base gets virt-what, dmidecode, pciutils and cpuid from the Ubuntu
# archive (apt verifies them) and antivm-check.sh as a oneshot unit; the guest
# boots without a NIC twice, once with QEMU's plain identity
# (render-linux-domain.py --plain) and once with the persona's, and the two
# reports land in OUT_DIR. Nothing of this reaches the base image.
#
#   sudo antivm-compare.sh OUT_DIR
set -euo pipefail
[[ ${EUID} -eq 0 ]] || { echo "Run as root" >&2; exit 1; }
out=${1:?usage: antivm-compare.sh OUT_DIR}
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
base=${SANDBOX_LINUX_DESKTOP_BASE:-/var/lib/honeypot-sandbox/base/ubuntu-desktop.qcow2}
persona=${base%.qcow2}.persona.json
render="$here/../render-linux-domain.py"
work=$(mktemp -d /var/lib/honeypot-sandbox/overlays/antivm.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
setfacl -m u:qemu:x "$work"  # QEMU reaches the overlays, nothing else here
install -d -m 0700 "$out"
export LIBGUESTFS_BACKEND=${LIBGUESTFS_BACKEND:-direct}
for identity in plain persona; do
  disk="$work/$identity.qcow2"
  qemu-img create -q -f qcow2 -F qcow2 -b "$base" "$disk"
  virt-customize -q -a "$disk" ${SANDBOX_UBUNTU_MIRROR:+--run-command "sed -i -E 's#https?://(archive|security)\\.ubuntu\\.com/#http://${SANDBOX_UBUNTU_MIRROR}/#g' /etc/apt/sources.list.d/ubuntu.sources"} \
    --run-command 'apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq virt-what dmidecode pciutils cpuid >/dev/null' \
    --copy-in "$here/antivm-check.sh:/usr/local/sbin" \
    --write '/etc/systemd/system/antivm.service:[Unit]
After=graphical.target
[Service]
Type=oneshot
ExecStart=/bin/bash -c "sleep 20; /bin/bash /usr/local/sbin/antivm-check.sh > /var/tmp/antivm.txt 2>&1; systemctl poweroff"
[Install]
WantedBy=graphical.target
' --run-command 'ln -sf /etc/systemd/system/antivm.service /etc/systemd/system/graphical.target.wants/antivm.service'
  chown root:qemu "$disk"; setfacl -m u:qemu:rw "$disk" 2>/dev/null || true
  name="lsbx-antivm-$identity-$$"
  args=(--persona "$persona" --name "$name" --disk "$disk" --network none --memory-mib 4096)
  [[ $identity == plain ]] && args+=(--plain)
  python3 -I "$render" "${args[@]}" >"$work/$identity.xml"
  cp "$work/$identity.xml" "$out/domain-$identity.xml"
  virsh create "$work/$identity.xml" >/dev/null
  deadline=$((SECONDS + 600))
  while virsh domstate "$name" >/dev/null 2>&1 && ((SECONDS < deadline)); do sleep 5; done
  virsh destroy "$name" >/dev/null 2>&1 || true
  rm -f "/var/lib/libvirt/qemu/nvram/${name}_VARS.fd"
  virt-cat -a "$disk" /var/tmp/antivm.txt >"$out/antivm-$identity.txt" || echo "no report from the $identity guest" >"$out/antivm-$identity.txt"
  echo "== $identity: $(grep SUMMARY "$out/antivm-$identity.txt")"
done
