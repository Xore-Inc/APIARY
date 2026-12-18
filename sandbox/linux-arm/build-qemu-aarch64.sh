#!/usr/bin/env bash
# build-qemu-aarch64.sh: the ARM system emulator for the Debian ARM sandbox guest (#4182).
#
# EL10 ships qemu-kvm for the host architecture only, so the arm64 guest runs
# under QEMU's own aarch64 system emulator (TCG, no KVM on an x86 host), built
# here from the upstream release tarball:
#   * tarball and detached signature from download.qemu.org;
#   * signature checked with gpgv against the QEMU release key, pinned by its
#     full fingerprint (the one www.qemu.org/download lists);
#   * only the aarch64-softmmu target, no user-mode emulators, installed under
#     PREFIX (root-owned) and labelled qemu_exec_t so libvirt's sVirt runs it
#     confined like /usr/libexec/qemu-kvm.
# The guest's UEFI firmware is Rocky's signed edk2-aarch64 package (CRB).
#
#   sudo build-qemu-aarch64.sh [--version 11.1.4] [--prefix /opt/apiary-qemu-aarch64]
#
# Writes PREFIX/PROVENANCE (version, tarball sha256, signing fingerprint, configure line).
set -euo pipefail
[[ ${EUID} -eq 0 ]] || {
  echo "Run as root" >&2; exit 1
}
version=11.1.4
prefix=/opt/apiary-qemu-aarch64
# QEMU release signing key (Michael Roth), www.qemu.org/download/ "GPG public key".
fingerprint=CEACC9E15534EBABB82D3FA03353C9CEF108B584
while (($#)); do
  case $1 in
    --version)
      version=${2:?}; shift
      ;;
    --prefix)
      prefix=${2:?}; shift
      ;;
    -h | --help)
      sed -n '2,20p' "$0"; exit 0
      ;;
    *)
      echo "unknown argument $1" >&2; exit 2
      ;;
  esac
  shift
done
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || {
  echo "bad version" >&2; exit 2
}

# libfdt from the distribution (CRB), so the build fetches nothing beyond the
# signed tarball (without it meson clones QEMU's dtc subproject from git).
dnf -y -q --disablerepo='nvidia*' install gcc make ninja-build python3 bzip2 flex bison \
  glib2-devel pixman-devel libslirp-devel libseccomp-devel libcap-ng-devel zlib-ng-compat-devel \
  gnupg2 policycoreutils-python-utils >/dev/null
dnf -y -q --disablerepo='nvidia*' --enablerepo=crb install edk2-aarch64 libfdt-devel >/dev/null

work=$(mktemp -d /var/tmp/qemu-aarch64-build.XXXXXX)
trap 'rm -rf -- "$work"' EXIT
cd "$work"
curl -fsSLO "https://download.qemu.org/qemu-$version.tar.xz"
curl -fsSLO "https://download.qemu.org/qemu-$version.tar.xz.sig"
export GNUPGHOME="$work/gnupg"
install -d -m 0700 "$GNUPGHOME"
gpg --quiet --batch --keyserver hkps://keys.openpgp.org --recv-keys "$fingerprint"
gpg --batch --export "$fingerprint" >release-key.gpg
got=$(gpg --batch --with-colons --show-keys release-key.gpg | awk -F: '$1 == "fpr" {print $10; exit}')
[[ $got == "$fingerprint" ]] || {
  echo "release key fingerprint $got is not the pinned $fingerprint" >&2; exit 1
}
gpgconf --kill all 2>/dev/null || true
gpgv --keyring "$work/release-key.gpg" "qemu-$version.tar.xz.sig" "qemu-$version.tar.xz"
sha=$(sha256sum "qemu-$version.tar.xz" | cut -d' ' -f1)
tar -xJf "qemu-$version.tar.xz"
cd "qemu-$version"
conf=(--prefix="$prefix" --target-list=aarch64-softmmu --disable-user --disable-docs --disable-gtk
  --disable-sdl --disable-opengl --disable-spice --disable-werror --enable-slirp --enable-seccomp
  --enable-cap-ng --enable-vnc --enable-tcg --enable-fdt=system)
./configure "${conf[@]}" >"$work/configure.log"
make -j"$(nproc)" >"$work/make.log" 2>&1 || {
  tail -40 "$work/make.log" >&2; exit 1
}
rm -rf -- "$prefix"
make install >"$work/install.log" 2>&1
chown -R root:root "$prefix"
chmod -R go-w "$prefix"
semanage fcontext -a -t qemu_exec_t "$prefix/bin/qemu-system-aarch64" 2>/dev/null ||
  semanage fcontext -m -t qemu_exec_t "$prefix/bin/qemu-system-aarch64"
restorecon -R "$prefix"
cat >"$prefix/PROVENANCE" <<EOF
qemu $version from https://download.qemu.org/qemu-$version.tar.xz
tarball sha256 $sha
signature verified with gpgv, release key $fingerprint
configure ${conf[*]}
built $(date -u +%FT%TZ) on $(hostname -s)
firmware: $(rpm -q edk2-aarch64)
EOF
"$prefix/bin/qemu-system-aarch64" --version | head -1
cat "$prefix/PROVENANCE"
