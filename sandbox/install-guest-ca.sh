#!/usr/bin/env bash
# install-guest-ca.sh: trust the sandbox's interception CA inside the Linux
# base image (#4102 phase 3, #4159).
#
# The HTTPS MITM mode decrypts the guest's TLS with a long-lived CA that
# netgw.py creates (netgw.py ca init, /etc/honeypot-sandbox/ca/ca.pem). The guest has to trust
# it from the first byte, so it is part of the image, not something a run
# injects. Only the CA certificate goes in; its key never leaves the host.
#
#   install-guest-ca.sh /path/new-image.qcow2        # an image prepare-linux-base.sh is building
#   install-guest-ca.sh --rebase                     # the installed base: unseal, add, reseal
#                                                    #   (a rollback copy is kept)
#
# prepare-linux-base.sh runs the first form on every build, so a rebuilt image
# always carries the CA. --rebase is for an existing image, and does exactly
# the same virt-customize step on a copy.
set -euo pipefail

[[ ${EUID} -eq 0 ]] || {
  echo "Run as root" >&2; exit 1
}
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ca=${SANDBOX_MITM_CA:-/etc/honeypot-sandbox/ca/ca.pem}
root_dir=/var/lib/honeypot-sandbox
export LIBGUESTFS_BACKEND=${LIBGUESTFS_BACKEND:-direct}

if [[ ! -r $ca ]]; then
  netgw=$script_dir/netgw.py
  [[ -f $netgw ]] || netgw=$script_dir/netgw/netgw.py
  python3 -I "$netgw" ca init
fi
[[ -r $ca ]] || {
  echo "interception CA $ca does not exist" >&2; exit 1
}
openssl x509 -in "$ca" -noout -subject >/dev/null

customize() {
  local image=$1
  virt-customize -a "$image" \
    --copy-in "$ca:/usr/local/share/ca-certificates/" \
    --run-command 'mv /usr/local/share/ca-certificates/ca.pem /usr/local/share/ca-certificates/apiary-sandbox-interception.crt && update-ca-certificates' \
    --run-command 'grep -c "BEGIN CERTIFICATE" /etc/ssl/certs/ca-certificates.crt >/var/log/honeypot-ca-count.txt' \
    --selinux-relabel
}

case ${1:-} in
  --rebase)
    base=${SANDBOX_LINUX_BASE:-$root_dir/base/ubuntu-noble.qcow2}
    rollback_dir=$root_dir/rollback-base
    stamp=$(date -u +%Y%m%dT%H%M%SZ)
    bash "$script_dir/seal-linux-base.sh" unseal
    restore_seal() { bash "$script_dir/seal-linux-base.sh" seal || true; }
    trap 'rm -f -- "$base.new"; restore_seal' EXIT
    install -d -m 0700 "$rollback_dir"
    cp --reflink=auto -- "$base" "$rollback_dir/$(basename "$base").$stamp"
    qemu-img convert -O qcow2 "$base" "$base.new"
    chown root:libvirt "$base.new"
    chmod 0640 "$base.new"
    customize "$base.new"
    mv -f -- "$base.new" "$base"
    echo "rollback copy: $rollback_dir/$(basename "$base").$stamp"
    echo "$(sha256sum "$base" | awk '{print $1}')  $base"
    ;;
  /*.qcow2)
    customize "$1"
    ;;
  *)
    echo "Usage: $0 <image.qcow2> | --rebase" >&2
    exit 2
    ;;
esac
