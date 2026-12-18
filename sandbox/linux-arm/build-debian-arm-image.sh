#!/usr/bin/env bash
# build-debian-arm-image.sh: the Debian ARM (arm64) sandbox guest image (#4182).
#
# Reproducible from official media only:
#   fetch    the Debian arm64 netinst ISO, SHA512SUMS and SHA512SUMS.sign from
#            cdimage.debian.org; the signature is checked with gpgv against the
#            Debian CD signing key pinned by fingerprint (www.debian.org/CD/verify),
#            then the ISO's SHA-512 against the signed list;
#   install  the Debian installer from that ISO, unattended (guest/preseed.cfg.in
#            rendered from the persona), under QEMU's aarch64 emulator (TCG; no KVM
#            for arm64 on this x86 host) with UEFI (Rocky's edk2-aarch64). Packages
#            come from deb.debian.org through QEMU's user-mode network; apt checks
#            the archive's signatures. The clock is real; the realism stage dates it;
#   realism  the persona (realism/generate_persona.py --os debian-arm64): its files
#            unpacked over / (virt-tar-in, numeric owners, backdated mtimes), then
#            two offline boots with the guest clock set back (install day, then
#            yesterday; guest/realism-boot.sh), no NIC;
#   finish   sparsified, hashed, installed as base/debian-arm64.qcow2 (root 0444 on
#            the read-only base mount) with its .sha256 and .persona.json, inventory.
# Nothing here runs a command inside the arm64 image on the host: libguestfs only
# reads and writes files (its appliance is x86_64).
#
#   sudo bash build-debian-arm-image.sh [--seed 4192] [--from-stage fetch|install|realism|finish]
#
# Stages are cached under /var/lib/honeypot-sandbox/build-debian-arm (root-only).
# Needs build-qemu-aarch64.sh first (/opt/apiary-qemu-aarch64). Takes about an
# hour and a half, most of it the emulated installer.
set -euo pipefail
[[ ${EUID} -eq 0 ]] || {
  echo "Run as root" >&2; exit 1
}
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
sandbox_dir=${SANDBOX_DIR:-$(cd -- "$here/.." && pwd)}
version=${SANDBOX_DEBIAN_VERSION:-13.8.0}
seed=4192
from_stage=fetch
while (($#)); do
  case $1 in
    --seed)
      seed=${2:?}; shift
      ;;
    --from-stage)
      from_stage=${2:?}; shift
      ;;
    -h | --help)
      sed -n '2,30p' "$0"; exit 0
      ;;
    *)
      echo "unknown argument $1" >&2; exit 2
      ;;
  esac
  shift
done
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && $seed =~ ^[0-9]+$ ]] || {
  echo "bad version or seed" >&2; exit 2
}
# Debian CD signing key (www.debian.org/CD/verify).
DEBIAN_CD_FPR=DF9B9C49EAA9298432589D76DA87E80D6294BE9B
media_url="https://cdimage.debian.org/debian-cd/$version/arm64/iso-cd"
iso_name="debian-$version-arm64-netinst.iso"
qemu=${SANDBOX_ARM_QEMU:-/opt/apiary-qemu-aarch64/bin/qemu-system-aarch64}
fw_code=/usr/share/edk2/aarch64/QEMU_EFI-silent-pflash.raw
fw_vars=/usr/share/edk2/aarch64/vars-template-pflash.raw
build=/var/lib/honeypot-sandbox/build-debian-arm
base_dir=/var/lib/honeypot-sandbox/base
out=$base_dir/debian-arm64.qcow2
export LIBGUESTFS_BACKEND=direct
install -d -m 0700 "$build" "$build/dl"
log() { printf '%s %s\n' "$(date -u +%FT%TZ)" "$*"; }
[[ -x $qemu && -r $fw_code && -r $fw_vars ]] || {
  echo "run build-qemu-aarch64.sh first (emulator or edk2-aarch64 missing)" >&2; exit 1
}

stage_fetch() {
  log "fetch: $iso_name and its signed checksums"
  cd "$build/dl"
  curl -fsSL -o SHA512SUMS "$media_url/SHA512SUMS"
  curl -fsSL -o SHA512SUMS.sign "$media_url/SHA512SUMS.sign"
  [[ -f $iso_name ]] || curl -fsSL -o "$iso_name.part" "$media_url/$iso_name"
  [[ -f $iso_name.part ]] && mv -f "$iso_name.part" "$iso_name"
  local gh="$build/gnupg"
  rm -rf -- "$gh"
  install -d -m 0700 "$gh"
  GNUPGHOME=$gh gpg --quiet --batch --keyserver hkps://keyring.debian.org --recv-keys "$DEBIAN_CD_FPR"
  GNUPGHOME=$gh gpg --batch --export "$DEBIAN_CD_FPR" >debian-cd.gpg
  local got
  got=$(GNUPGHOME=$gh gpg --batch --with-colons --show-keys debian-cd.gpg | awk -F: '$1 == "fpr" {print $10; exit}')
  [[ $got == "$DEBIAN_CD_FPR" ]] || {
    echo "Debian CD key fingerprint $got is not $DEBIAN_CD_FPR" >&2; exit 1
  }
  GNUPGHOME=$gh gpgconf --kill all 2>/dev/null || true
  gpgv --keyring "$build/dl/debian-cd.gpg" SHA512SUMS.sign SHA512SUMS
  grep -E "  $iso_name\$" SHA512SUMS | sha512sum -c --quiet
  {
    echo "media: $media_url/$iso_name"
    echo "sha512: $(grep -E "  $iso_name\$" SHA512SUMS | cut -d' ' -f1)"
    echo "SHA512SUMS signature: good, Debian CD signing key $DEBIAN_CD_FPR"
    echo "fetched: $(date -u +%FT%TZ)"
  } >"$build/provenance.txt"
  cat "$build/provenance.txt"
  cd - >/dev/null
}

stage_install() {
  log "install: Debian installer under TCG (about an hour)"
  local work="$build/install" mnt
  rm -rf -- "$work"
  install -d -m 0700 "$work"
  mnt=$(mktemp -d)
  mount -o loop,ro "$build/dl/$iso_name" "$mnt"
  cp "$mnt/install.a64/vmlinuz" "$mnt/install.a64/initrd.gz" "$work/"
  umount "$mnt"
  rmdir "$mnt"
  local p=$build/persona/persona.json hash
  hash=$(openssl passwd -6 "$(head -c 24 /dev/urandom | base64)")
  sed -e "s|@HOSTNAME@|$(jq -r .hostname "$p")|" -e "s|@DOMAIN@|$(jq -r .organisation.domain "$p")|" \
    -e "s|@FULLNAME@|$(jq -r .user.display_name "$p")|" -e "s|@USERNAME@|$(jq -r .user.username "$p")|" \
    -e "s|@TIMEZONE@|$(jq -r .timezone "$p")|" -e "s|@PASSWORD_HASH@|$hash|" \
    "$here/guest/preseed.cfg.in" >"$work/preseed.cfg"
  (cd "$work" && cp initrd.gz initrd-preseed.gz && echo preseed.cfg | cpio -H newc -o --quiet | gzip >>initrd-preseed.gz)
  rm -f -- "$work/preseed.cfg" # the hash is in the initrd copy only, deleted below
  qemu-img create -q -f qcow2 "$work/disk.qcow2" 120G
  cp "$fw_vars" "$work/vars.raw"
  timeout 4h "$qemu" -M virt,gic-version=3 -cpu neoverse-n1 -smp 4 -m 4096 -accel tcg,thread=multi,tb-size=1024 \
    -drive if=pflash,format=raw,readonly=on,file="$fw_code" -drive if=pflash,format=raw,file="$work/vars.raw" \
    -kernel "$work/vmlinuz" -initrd "$work/initrd-preseed.gz" \
    -append "auto=true priority=critical preseed/file=/preseed.cfg console=ttyAMA0 DEBIAN_FRONTEND=text ---" \
    -device virtio-scsi-pci,id=scsi -drive if=none,id=cd,file="$build/dl/$iso_name",media=cdrom,readonly=on -device scsi-cd,drive=cd \
    -drive if=none,id=hd,file="$work/disk.qcow2",format=qcow2,cache=unsafe -device virtio-blk-pci,drive=hd \
    -netdev user,id=n0 -device virtio-net-pci,netdev=n0 \
    -display none -serial file:"$build/install-console.log" -monitor none -no-reboot
  rm -f -- "$work/initrd-preseed.gz"
  local user
  user=$(jq -r .user.username "$p")
  virt-ls -a "$work/disk.qcow2" "/home/$user" >/dev/null || {
    echo "install did not finish (see $build/install-console.log)" >&2; exit 1
  }
  virt-cat -a "$work/disk.qcow2" /etc/debian_version
  mv -f "$work/disk.qcow2" "$build/stage-install.qcow2"
}

realism_boot() { # disk stage rtc-base
  local disk=$1 stage=$2 rtc=$3 vars="$build/realism-vars.raw"
  virt-customize -q -a "$disk" --no-network --write "/var/lib/realism/stage:$stage" >/dev/null
  cp "$fw_vars" "$vars"
  log "realism: boot $stage at $rtc"
  timeout 40m "$qemu" -M virt,gic-version=3 -cpu neoverse-n1 -smp 4 -m 4096 -accel tcg,thread=multi \
    -drive if=pflash,format=raw,readonly=on,file="$fw_code" -drive if=pflash,format=raw,file="$vars" \
    -drive if=none,id=hd,file="$disk",format=qcow2,cache=unsafe -device virtio-blk-pci,drive=hd \
    -rtc base="$rtc",clock=vm -nic none -display none -serial file:"$build/realism-$stage-console.log" -monitor none -no-reboot
  rm -f -- "$vars"
}

stage_realism() {
  local disk="$build/stage-realism.qcow2" p=$build/persona/persona.json installed user
  cp --sparse=always "$build/stage-install.qcow2" "$disk"
  installed=$(jq -r .installed_at "$p")
  user=$(jq -r .user.username "$p")
  virt-tar-in -a "$disk" "$build/persona/rootfs.tar" /
  # Each boot starts from blank UEFI variables (the installer's boot entry names
  # the install-time virtio disk). Shim's fallback (EFI/BOOT/fbaa64.efi) would
  # then re-create entries and reset; without it the removable path
  # (EFI/BOOT/BOOTAA64.EFI, shim) boots GRUB directly.
  local esp
  esp=$(virt-filesystems -a "$disk" --filesystems --long | awk '$3 == "vfat" {print $1; exit}')
  [[ $esp == /dev/* ]] && guestfish -a "$disk" run : mount "$esp" / : rm-f /EFI/BOOT/fbaa64.efi
  # The HTTPS MITM mode's interception CA (netgw.py ca init), trusted from the
  # first byte like on the other Linux guests (install-guest-ca.sh); the
  # realism boot runs update-ca-certificates. Only the certificate goes in.
  local ca=${SANDBOX_MITM_CA:-/etc/honeypot-sandbox/ca/ca.pem} ca_args=()
  [[ -r $ca ]] && ca_args=(--copy-in "$ca:/usr/local/share/ca-certificates/"
    --move /usr/local/share/ca-certificates/ca.pem:/usr/local/share/ca-certificates/apiary-sandbox-interception.crt)
  virt-customize -q -a "$disk" --no-network "${ca_args[@]}" \
    --mkdir /var/lib/realism \
    --write "/var/lib/realism/installed:$installed" \
    --write "/var/lib/realism/user:$user" \
    --copy-in "$here/guest/realism-boot.sh:/usr/local/sbin" \
    --chmod "0755:/usr/local/sbin/realism-boot.sh" \
    --write '/etc/systemd/system/realism.service:[Unit]
After=multi-user.target
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/realism-boot.sh
[Install]
WantedBy=multi-user.target
' \
    --link /etc/systemd/system/realism.service:/etc/systemd/system/multi-user.target.wants/realism.service >/dev/null
  realism_boot "$disk" 1 "$(date -u -d "$installed" '+%Y-%m-%dT09:30:00')"
  realism_boot "$disk" 2 "$(date -u -d 'yesterday' '+%Y-%m-%dT14:10:00')"
  virt-customize -q -a "$disk" --no-network \
    --delete /etc/systemd/system/multi-user.target.wants/realism.service --delete /etc/systemd/system/realism.service \
    --delete /usr/local/sbin/realism-boot.sh --delete /var/lib/realism \
    --truncate /etc/machine-id --delete /var/lib/dbus/machine-id >/dev/null
  virt-cat -a "$disk" /var/log/syslog 2>/dev/null | grep -c realism >/dev/null || true
}

stage_finish() {
  local disk="$build/stage-realism.qcow2" final="$build/debian-arm64.qcow2"
  rm -f -- "$final"
  TMPDIR=$build virt-sparsify --quiet --check-tmpdir=continue --compress "$disk" "$final"
  sha256sum "$final" | awk '{print $1"  debian-arm64.qcow2"}' >"$final.sha256"
  log "finish: install into $base_dir"
  bash "$sandbox_dir/seal-linux-base.sh" unseal
  install -m 0444 -o root -g root "$final" "$out.new"
  mv -f -- "$out.new" "$out"
  install -m 0444 -o root -g root "$final.sha256" "$out.sha256"
  install -m 0444 -o root -g root "$build/persona/persona.json" "$base_dir/debian-arm64.persona.json"
  install -m 0444 -o root -g root "$build/provenance.txt" "$base_dir/debian-arm64.provenance.txt"
  bash "$sandbox_dir/seal-linux-base.sh" seal
  python3 -I "$sandbox_dir/image-inventory.py" --route linux-sandbox --image debian-arm64 --disk "$out" || echo "image inventory not written" >&2
  log "done: $out ($(cut -c1-16 "$out.sha256"))"
}

if [[ ! -s $build/persona/persona.json ]]; then
  rm -rf -- "$build/persona"
  python3 -I "$sandbox_dir/realism/generate_persona.py" --seed "$seed" --os debian-arm64 --out "$build/persona" \
    --reference "$(date -u -d 'yesterday 17:00' +%FT%H:00:00Z)"
fi
case $from_stage in
  fetch)
    stage_fetch
    stage_install
    stage_realism
    stage_finish
    ;;
  install)
    stage_install
    stage_realism
    stage_finish
    ;;
  realism)
    stage_realism
    stage_finish
    ;;
  finish) stage_finish ;;
  *)
    echo "unknown stage $from_stage" >&2; exit 2
    ;;
esac
