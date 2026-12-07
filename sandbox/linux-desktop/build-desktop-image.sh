#!/usr/bin/env bash
# build-desktop-image.sh: the Linux sandbox's desktop golden image (#4182).
#
#   sudo SANDBOX_UBUNTU_MIRROR=de.archive.ubuntu.com bash build-desktop-image.sh [--seed 4190] [--from-stage packages|realism|finish]
#
# Base: the current Ubuntu LTS cloud image from cloud-images.ubuntu.com
# (release directory, not the dailies), SHA256SUMS checked against its gpgv
# signature with Ubuntu's cloud image signing key fetched by pinned
# fingerprint. On it, offline with virt-customize, the desktop from the
# official Ubuntu archive (Xubuntu's minimal XFCE desktop, lightdm auto-login
# to the persona user), the office/browser/mail/media/archive applications,
# Firefox from Mozilla's signed APT repository, Google Chrome from Google's
# signed APT repository, Thunderbird from Mozilla's release tarball (SHA512SUMS
# checked against Mozilla's release signing key; Ubuntu ships Thunderbird only
# as a snap, and snapd is kept out of the image), and the analysis tooling the
# Linux runner needs (strace, tcpdump, qemu-user-static, Wine, ...).
#
# Then the persona (realism/generate_persona.py --os ubuntu): two offline
# "realism boots" of the image without a NIC, its clock set back to the
# persona's first login and to yesterday, where the session and every
# application create their own profiles and the generated documents, history,
# mail and recent files go in (guest/realism-boot.sh). The hardware the guest
# sees is the persona's (render-linux-domain.py).
#
# Output: /var/lib/honeypot-sandbox/base/ubuntu-desktop.qcow2 (+ .sha256,
# .persona.json beside it), root 0444 on the read-only base mount
# (seal-linux-base.sh), and its Applications inventory for the run dialog
# (image-inventory.py, #4224). Stages are cached under the build directory so
# a failed later stage restarts with --from-stage.
set -euo pipefail

[[ ${EUID} -eq 0 ]] || {
  echo "Run as root" >&2; exit 1
}
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
sandbox_dir=$(cd -- "$script_dir/.." && pwd)
seed=4190
from_stage=fetch
while (($#)); do
  case $1 in
    --seed)
      seed=$2; shift 2
      ;;
    --from-stage)
      from_stage=$2; shift 2
      ;;
    *)
      echo "unknown argument $1" >&2; exit 2
      ;;
  esac
done
[[ $seed =~ ^[0-9]{1,9}$ ]] || {
  echo "bad seed" >&2; exit 2
}
case $from_stage in fetch | packages | realism | finish) ;; *)
  echo "bad stage" >&2; exit 2
  ;;
esac

release=${SANDBOX_DESKTOP_RELEASE:-resolute}
release_version=${SANDBOX_DESKTOP_VERSION:-26.04}
image_name="ubuntu-${release_version}-server-cloudimg-amd64.img"
image_url="https://cloud-images.ubuntu.com/releases/${release}/release"
root_dir=/var/lib/honeypot-sandbox
build=${SANDBOX_DESKTOP_BUILD_DIR:-$root_dir/build-desktop}
base_dir=$root_dir/base
out="$base_dir/ubuntu-desktop.qcow2"
export LIBGUESTFS_BACKEND=${LIBGUESTFS_BACKEND:-direct}
install -d -m 0700 -o root -g root "$build" "$build/dl" "$build/keys"
log() { printf '%s %s\n' "$(date -u +%H:%M:%SZ)" "$*"; }

# Pinned signing keys, each fetched from keyserver.ubuntu.com and re-checked
# by fingerprint before use (never trusted on TLS alone).
UBUNTU_CLOUD_FPR=D2EB44626FDDC30B513D5BB71A5D6C4C7DB87C81 # UEC Image Automatic Signing Key <cdimage@ubuntu.com>
MOZILLA_APT_FPR=35BAA0B33E9EB396F59CA838C0BA5CE6DC6315A3  # Mozilla Software Releases (packages.mozilla.org)
MOZILLA_REL_FPR=14F26682D0916CDD81E37B6D61B7B526D98F0353  # Mozilla Software Releases <release@mozilla.com>
GOOGLE_APT_FPR=EB4C1BFD4F042F6DDDCCEC917721F63BD38B4796   # Google Inc. (Linux Packages Signing Authority)

fetch_key() { # fingerprint output-keyring
  local fpr=$1 ring=$2 home
  home=$(mktemp -d "$build/gnupg.XXXXXX")
  chmod 700 "$home"
  if [[ ! -s $ring ]]; then
    GNUPGHOME="$home" gpg --batch --keyserver hkps://keyserver.ubuntu.com --recv-keys "$fpr"
    GNUPGHOME="$home" gpg --batch --export "$fpr" >"$ring"
  fi
  local got
  got=$(GNUPGHOME="$home" gpg --batch --with-colons --import-options show-only --import "$ring" | awk -F: '$1=="fpr"{print $10}')
  rm -rf -- "$home"
  grep -qx "$fpr" <<<"$got" || {
    echo "keyring $ring does not hold $fpr" >&2
    rm -f -- "$ring"; exit 1
  }
}

dl() { curl --fail --location --proto '=https' --tlsv1.2 --retry 3 -sS --output "$2" "$1"; }

stage_fetch() {
  log "fetch: $image_url/$image_name"
  fetch_key "$UBUNTU_CLOUD_FPR" "$build/keys/ubuntu-cloud.gpg"
  dl "$image_url/SHA256SUMS" "$build/dl/SHA256SUMS"
  dl "$image_url/SHA256SUMS.gpg" "$build/dl/SHA256SUMS.gpg"
  gpgv --keyring "$build/keys/ubuntu-cloud.gpg" "$build/dl/SHA256SUMS.gpg" "$build/dl/SHA256SUMS" 2>&1 | tee "$build/verify-ubuntu.txt"
  if ! (cd "$build/dl" && grep -E "[ *]${image_name}\$" SHA256SUMS | sha256sum --check --status -); then
    dl "$image_url/$image_name" "$build/dl/$image_name"
  fi
  (cd "$build/dl" && grep -E "[ *]${image_name}\$" SHA256SUMS | sha256sum --check -) | tee -a "$build/verify-ubuntu.txt"

  # Thunderbird: Mozilla's current release, tarball + SHA512SUMS + signature.
  fetch_key "$MOZILLA_REL_FPR" "$build/keys/mozilla-releases.gpg"
  tb=$(curl -fsS --proto '=https' https://product-details.mozilla.org/1.0/thunderbird_versions.json | jq -r .LATEST_THUNDERBIRD_VERSION)
  [[ $tb =~ ^[0-9]+(\.[0-9]+)*(esr)?$ ]] || {
    echo "bad Thunderbird version $tb" >&2; exit 1
  }
  tb_url="https://download-installer.cdn.mozilla.net/pub/thunderbird/releases/$tb"
  dl "$tb_url/SHA512SUMS" "$build/dl/tb-SHA512SUMS"
  dl "$tb_url/SHA512SUMS.asc" "$build/dl/tb-SHA512SUMS.asc"
  gpgv --keyring "$build/keys/mozilla-releases.gpg" "$build/dl/tb-SHA512SUMS.asc" "$build/dl/tb-SHA512SUMS" 2>&1 | tee "$build/verify-thunderbird.txt"
  tb_file=$(awk '$2 ~ /^linux-x86_64\/en-US\/thunderbird-[0-9.]+(esr)?\.tar\.(xz|bz2)$/ {print $2; exit}' "$build/dl/tb-SHA512SUMS")
  [[ -n $tb_file ]] || {
    echo "no linux-x86_64 en-US tarball in Thunderbird $tb SHA512SUMS" >&2; exit 1
  }
  dl "$tb_url/$tb_file" "$build/dl/thunderbird.tar"
  want=$(awk -v f="$tb_file" '$2 == f {print $1}' "$build/dl/tb-SHA512SUMS")
  [[ $(sha512sum "$build/dl/thunderbird.tar" | awk '{print $1}') == "$want" ]] || {
    echo "Thunderbird tarball hash mismatch" >&2; exit 1
  }
  echo "thunderbird $tb $tb_file sha512 OK" | tee -a "$build/verify-thunderbird.txt"
  printf '%s\n' "$tb" >"$build/thunderbird-version"

  # APT keys for Mozilla's and Google's repositories, as dearmored keyrings.
  fetch_key "$MOZILLA_APT_FPR" "$build/keys/packages.mozilla.org.gpg"
  fetch_key "$GOOGLE_APT_FPR" "$build/keys/google-chrome.gpg"
}

stage_packages() {
  log "packages: 120 GiB (thin) disk from the verified cloud image"
  local disk="$build/stage-packages.qcow2" part
  rm -f -- "$disk"
  part=$(virt-filesystems --filesystems --long -a "$build/dl/$image_name" |
    awk 'NR == 1 {for (i = 1; i <= NF; i++) if ($i == "Size") c = i; next} $2 == "filesystem" && $3 == "ext4" && c {print $c, $1}' |
    sort -nr | awk 'NR == 1 {print $2}')
  [[ $part == /dev/* ]] || {
    echo "no root filesystem found" >&2; exit 1
  }
  qemu-img create -q -f qcow2 "$disk" 120G # #4182: an office PC disk is >= 100 GB (thin)
  virt-resize --quiet --expand "$part" "$build/dl/$image_name" "$disk"

  local mirror_cmd=()
  if [[ -n ${SANDBOX_UBUNTU_MIRROR:-} ]]; then
    [[ $SANDBOX_UBUNTU_MIRROR =~ ^[a-z0-9.-]+\.ubuntu\.com$ ]] || {
      echo "SANDBOX_UBUNTU_MIRROR must be an *.ubuntu.com host" >&2; exit 1
    }
    mirror_cmd=(--run-command "sed -i -E 's#https?://(archive|security)\.ubuntu\.com/#http://${SANDBOX_UBUNTU_MIRROR}/#g' /etc/apt/sources.list.d/ubuntu.sources")
  fi
  local user hostname display tz
  user=$(jq -r .user.username "$build/persona/persona.json")
  display=$(jq -r .user.display_name "$build/persona/persona.json")
  hostname=$(jq -r .hostname "$build/persona/persona.json")
  tz=$(jq -r .timezone "$build/persona/persona.json")
  [[ $user =~ ^[a-z][a-z0-9]{1,30}$ && $hostname =~ ^[A-Za-z0-9-]{1,63}$ && $tz =~ ^[A-Za-z_]+/[A-Za-z_]+$ ]] || {
    echo "persona fields failed validation" >&2; exit 1
  }
  # A random login password the build forgets: the account looks like any
  # other, and nobody (sample included) can sudo with it.
  local pwhash
  pwhash=$(openssl passwd -6 "$(head -c 24 /dev/urandom | base64)")
  rm -rf -- "$build/tb-unpack"
  install -d -m 0700 "$build/tb-unpack"
  tar -C "$build/tb-unpack" --no-same-owner -xf "$build/dl/thunderbird.tar"
  [[ -x $build/tb-unpack/thunderbird/thunderbird ]] || {
    echo "Thunderbird tarball has no thunderbird/thunderbird" >&2; exit 1
  }
  local files="$script_dir/guest/files"

  apt_get='DEBIAN_FRONTEND=noninteractive apt-get -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold -y'
  virt-customize -a "$disk" \
    "${mirror_cmd[@]}" \
    --copy-in "$build/keys/packages.mozilla.org.gpg:/etc/apt/keyrings" \
    --copy-in "$build/keys/google-chrome.gpg:/etc/apt/keyrings" \
    --copy-in "$files/apt/mozilla.sources:/etc/apt/sources.list.d" \
    --copy-in "$files/apt/google-chrome.sources:/etc/apt/sources.list.d" \
    --copy-in "$files/apt/preferences-mozilla:/etc/apt/preferences.d" \
    --copy-in "$files/apt/preferences-nosnap:/etc/apt/preferences.d" \
    --run-command 'mv /etc/apt/preferences.d/preferences-mozilla /etc/apt/preferences.d/mozilla && mv /etc/apt/preferences.d/preferences-nosnap /etc/apt/preferences.d/nosnap' \
    --run-command "dpkg --add-architecture i386 && apt-get update" \
    --run-command "$apt_get purge cloud-init cloud-guest-utils snapd lxd-installer lxd-agent-loader 2>/dev/null || true" \
    --run-command "$apt_get install linux-generic xubuntu-desktop-minimal lightdm lightdm-gtk-greeter network-manager network-manager-gnome \
        libreoffice-writer libreoffice-calc libreoffice-impress libreoffice-gtk3 libreoffice-basic-stack libreoffice-script-provider-python \
        evince mousepad vlc ristretto file-roller engrampa p7zip-full unrar default-jre python3 curl wget openssh-client \
        firefox google-chrome-stable galculator xfce4-screenshooter thunar-archive-plugin cups-client \
        fonts-liberation fonts-dejavu-core language-pack-en hunspell-en-us \
        xdotool wmctrl x11-utils xauth libnss3-tools sqlite3 jq \
        strace lsof file procps iproute2 tcpdump binutils python3-pefile libimage-exiftool-perl osslsigncode cabextract \
        qemu-user-binfmt binfmt-support xvfb wine wine64 wine32:i386 nodejs php-cli" \
    --run-command "$apt_get purge light-locker xfce4-screensaver gnome-initial-setup update-notifier apport whoopsie 2>/dev/null || true" \
    --run-command "$apt_get purge gdm3 ubuntu-session gnome-shell 2>/dev/null || true" \
    --run-command 'echo /usr/sbin/lightdm >/etc/X11/default-display-manager && ln -sf /usr/lib/systemd/system/lightdm.service /etc/systemd/system/display-manager.service' \
    --run-command "$apt_get autoremove --purge" \
    --mkdir /opt/thunderbird \
    --copy-in "$build/tb-unpack/thunderbird:/opt" \
    --run-command 'chown -R root:root /opt/thunderbird && ln -sf /opt/thunderbird/thunderbird /usr/local/bin/thunderbird' \
    --copy-in "$files/thunderbird.desktop:/usr/share/applications" \
    --mkdir /etc/firefox/policies --copy-in "$files/firefox-policies.json:/etc/firefox/policies" \
    --run-command 'mv /etc/firefox/policies/firefox-policies.json /etc/firefox/policies/policies.json' \
    --mkdir /etc/opt/chrome/policies/managed --copy-in "$files/chrome-policies.json:/etc/opt/chrome/policies/managed" \
    --copy-in "$files/libreoffice-site.xcd:/usr/lib/libreoffice/share/registry" \
    --mkdir /etc/X11/xorg.conf.d --copy-in "$files/10-display.conf:/etc/X11/xorg.conf.d" \
    --copy-in "$files/blacklist-hypervisor.conf:/etc/modprobe.d" \
    --copy-in "$files/01-network-manager-all.yaml:/etc/netplan" \
    --run-command 'rm -f /etc/netplan/50-cloud-init.yaml /etc/cloud -r; chmod 0600 /etc/netplan/01-network-manager-all.yaml' \
    --copy-in "$files/Wired connection 1.nmconnection:/etc/NetworkManager/system-connections" \
    --run-command "chown root:root '/etc/NetworkManager/system-connections/Wired connection 1.nmconnection' && chmod 0600 '/etc/NetworkManager/system-connections/Wired connection 1.nmconnection'" \
    --run-command 'systemctl disable systemd-networkd.service systemd-networkd-wait-online.service 2>/dev/null || true' \
    --run-command 'systemctl disable --now ssh.service ssh.socket 2>/dev/null || true' \
    --run-command 'systemctl set-default graphical.target' \
    --run-command "useradd --create-home --uid 1000 --shell /bin/bash --comment '$display,,,' --groups adm,cdrom,sudo,dip,plugdev,users,lpadmin $user" \
    --run-command "usermod -p '$pwhash' $user" \
    --run-command 'userdel -r ubuntu 2>/dev/null || true' \
    --mkdir /etc/lightdm/lightdm.conf.d \
    --write "/etc/lightdm/lightdm.conf.d/60-autologin.conf:[Seat:*]
autologin-user=$user
autologin-user-timeout=0
autologin-session=xubuntu
" \
    --hostname "$hostname" \
    --run-command "sed -i '/127.0.1.1/d' /etc/hosts && printf '127.0.1.1\t%s\n' '$hostname' >>/etc/hosts" \
    --timezone "$tz" \
    --run-command "update-locale LANG=en_US.UTF-8" \
    --run-command 'sed -i -E "s/^GRUB_CMDLINE_LINUX_DEFAULT=.*/GRUB_CMDLINE_LINUX_DEFAULT=\"quiet splash\"/; s/^GRUB_TIMEOUT=.*/GRUB_TIMEOUT=0/" /etc/default/grub; rm -f /etc/default/grub.d/50-cloudimg-settings.cfg /etc/default/grub.d/40-force-partuuid.cfg; update-grub' \
    --run-command 'e2label "$(findmnt -n -o SOURCE /)" "" 2>/dev/null; sed -i -E "s#^LABEL=cloudimg-rootfs#UUID=$(findmnt -n -o UUID /)#; s#(\s/\s+ext4\s+\S+\s+0\s+)1#\10#" /etc/fstab; update-grub' \
    --run-command 'apt-get clean && rm -rf /var/lib/apt/lists/*' \
    --selinux-relabel 2>&1 | tee "$build/packages.log"
  # The guest's CA for the HTTPS MITM network mode (#4102 phase 3): system
  # store, Firefox (policy) and Chrome (the user's NSS database, later).
  bash "$sandbox_dir/install-guest-ca.sh" "$disk" || echo "WARN: guest CA not installed (install-guest-ca.sh)" >&2
}

realism_boot() { # disk stage clock-offset-seconds
  local disk=$1 stage=$2 offset=$3 name="lsbx-realism-$2-$$" xml
  log "realism boot: $stage (clock $offset s)"
  virt-customize -a "$disk" --write "/var/lib/realism/stage:$stage" >/dev/null
  xml=$(mktemp "$build/domain.XXXXXX.xml")
  python3 -I "$script_dir/render-linux-domain.py" --persona "$build/persona/persona.json" --name "$name" --disk "$disk" \
    --network none --clock-offset "$offset" --memory-mib 4096 --vnc >"$xml"
  # QEMU runs as its own account (qemu on EL): it needs to reach the disk in
  # the root-only build directory, nothing else there.
  setfacl -m u:qemu:x "$build"
  setfacl -m u:qemu:rw "$disk"
  virsh create "$xml" >/dev/null
  local deadline=$((SECONDS + 1200)) shot=0
  while virsh domstate "$name" >/dev/null 2>&1 && ((SECONDS < deadline)); do
    sleep 10
    if ((++shot % 6 == 0)); then virsh screenshot "$name" "$build/realism-$stage-$shot.ppm" >/dev/null 2>&1 || true; fi
  done
  if virsh domstate "$name" >/dev/null 2>&1; then
    virsh screenshot "$name" "$build/realism-$stage-timeout.ppm" >/dev/null 2>&1 || true
    virsh destroy "$name" >/dev/null 2>&1 || true
    rm -f -- "$xml"
    echo "realism boot $stage did not power off within 20 min" >&2
    exit 1
  fi
  rm -f -- "$xml" "/var/lib/libvirt/qemu/nvram/${name}_VARS.fd"
  virt-cat -a "$disk" "/var/lib/realism/realism-$stage.log" | tee "$build/realism-$stage.log"
}

stage_realism() {
  local disk="$build/stage-realism.qcow2" installed_s now age_days
  cp --sparse=always "$build/stage-packages.qcow2" "$disk"
  virt-customize -a "$disk" \
    --mkdir /var/lib/realism \
    --copy-in "$build/persona/payload:/var/lib/realism" \
    --copy-in "$build/persona/home:/var/lib/realism" \
    --copy-in "$build/persona/browser:/var/lib/realism" \
    --copy-in "$build/persona/mail:/var/lib/realism" \
    --copy-in "$build/persona/persona.json:/var/lib/realism" \
    --copy-in "$build/persona/payload-manifest.json:/var/lib/realism" \
    --copy-in "$script_dir/guest/realism-boot.sh:/usr/local/sbin" \
    --write '/etc/systemd/system/realism.service:[Unit]
Description=realism
After=graphical.target

[Service]
Type=oneshot
ExecStart=/bin/bash /usr/local/sbin/realism-boot.sh
TimeoutStartSec=1100

[Install]
WantedBy=graphical.target
' \
    --run-command 'ln -sf /etc/systemd/system/realism.service /etc/systemd/system/graphical.target.wants/realism.service' \
    --run-command 'chmod -R go-rwx /var/lib/realism' >/dev/null
  age_days=$(jq -r .install_age_days "$build/persona/persona.json")
  realism_boot "$disk" first $((-(age_days - 1) * 86400))
  realism_boot "$disk" recent -86400
}

stage_finish() {
  local disk="$build/stage-realism.qcow2" installed final="$build/ubuntu-desktop.qcow2"
  installed=$(jq -r .installed_at "$build/persona/persona.json")
  log "finish: remove the build's traces, date the install to $installed"
  # #4182: no mDNS/printer browsing and no DHCP (NetworkManager loads the
  # static profile only when root owns it; without it it falls back to DHCP).
  # #4406: nor does the initramfs run a DHCP client (dracut's networkd module):
  # their broadcast/multicast reaches the host's
  # virbr-hpsbx input hook, where the isolation table drops and counts it,
  # and a counted drop is an isolation alert (analyzer-readiness-probe.py).
  virt-customize -a "$disk" \
    --copy-in "$script_dir/guest/files/firefox-policies.json:/etc/firefox/policies" \
    --copy-in "$script_dir/guest/files/libreoffice-site.xcd:/usr/lib/libreoffice/share/registry" \
    --run-command 'mv -f /etc/firefox/policies/firefox-policies.json /etc/firefox/policies/policies.json' \
    --run-command 'for d in /home/*/.config/mozilla/firefox/*.default*; do rm -rf "$d/sessionstore-backups" "$d/sessionstore.jsonlz4"; done; true' \
    --run-command 'for f in /home/*/.config/google-chrome/Default/Preferences; do [ -f "$f" ] && jq ".profile.exit_type = \"Normal\" | .profile.exited_cleanly = true" "$f" >"$f.new" && cat "$f.new" >"$f" && rm -f "$f.new"; done; true' \
    --run-command 'systemctl mask avahi-daemon.service avahi-daemon.socket cups-browsed.service 2>/dev/null; true' \
    --run-command "chown root:root /etc/NetworkManager/system-connections/*.nmconnection && chmod 0600 /etc/NetworkManager/system-connections/*.nmconnection" \
    --write '/etc/NetworkManager/conf.d/no-auto-default.conf:[main]
no-auto-default=*
' \
    --write '/etc/dracut.conf.d/10-apiary-no-network.conf:# #4406: the initramfs carries no network stack. Ubuntu 26.04 builds its
# initramfs with dracut, whose systemd-networkd module ships a catch-all
# DHCP=yes profile; networkd is socket-activated by the first link event, so
# at boot (intermittently, depending on how fast the root disk shows up) the
# initramfs sent one DHCP DISCOVER on the sandbox NIC before the persona
# profile existed. Same module list as dracut'"'"'s own no-network profile.
omit_dracutmodules+=" net-lib systemd-networkd "
' \
    --run-command 'update-initramfs -u -k all' \
    --run-command 'set -e; n=0; for i in /boot/initrd.img-*; do [ -f "$i" ] || continue; n=$((n+1)); if lsinitrd "$i" | grep -q -e systemd-networkd -e dracut-default.network -e net-lib.sh; then echo "initramfs $i still carries a network stack (#4406)" >&2; exit 1; fi; done; [ "$n" -gt 0 ]' \
    --run-command 'rm -f /etc/systemd/system/graphical.target.wants/realism.service /etc/systemd/system/realism.service /usr/local/sbin/realism-boot.sh; rm -rf /var/lib/realism' \
    --run-command "touch -d '$installed' /var/log/installer 2>/dev/null; true" \
    --run-command "find /etc /usr /opt /var/lib/dpkg /var/cache/debconf /boot -xdev -newermt '$installed' ! -newermt '$(date -u -d '-2 days' +%FT%TZ)' -exec touch -h -d '$installed' {} + 2>/dev/null; true" \
    --run-command 'sed -i -E "s/^(Start-Date|End-Date): [0-9-]+  [0-9:]+/\1: '"$(date -u -d "$installed" '+%Y-%m-%d  %H:%M:%S')"'/" /var/log/apt/history.log 2>/dev/null; true' \
    --run-command 'rm -rf /opt/honeypot /var/lib/honeypot-result /var/log/honeypot-ca-count.txt /root/*.txt; rm -f /var/log/cloud-init*.log /etc/machine-id /var/lib/dbus/machine-id; touch /etc/machine-id; rm -rf /var/lib/cloud /tmp/* /var/tmp/*' \
    --run-command 'apt-get clean; rm -rf /var/lib/apt/lists/*' >/dev/null
  # Chrome reads the user's NSS database for local roots (MITM network mode).
  local user
  user=$(jq -r .user.username "$build/persona/persona.json")
  virt-customize -a "$disk" --run-command "if [ -f /usr/local/share/ca-certificates/apiary-sandbox-interception.crt ]; then install -d -o $user -g $user -m 0700 /home/$user/.pki/nssdb; [ -f /home/$user/.pki/nssdb/cert9.db ] || runuser -u $user -- certutil -N -d sql:/home/$user/.pki/nssdb --empty-password </dev/null 2>/dev/null; runuser -u $user -- certutil -A -d sql:/home/$user/.pki/nssdb -n 'Corporate Root CA' -t C,, -i /usr/local/share/ca-certificates/apiary-sandbox-interception.crt </dev/null; fi; true" >/dev/null
  virt-sparsify --quiet --compress "$disk" "$final"
  sha256sum "$final" | awk '{print $1"  ubuntu-desktop.qcow2"}' >"$final.sha256"
  log "finish: install into $base_dir"
  bash "$sandbox_dir/seal-linux-base.sh" unseal
  install -m 0444 -o root -g root "$final" "$out.new"
  mv -f -- "$out.new" "$out"
  install -m 0444 -o root -g root "$final.sha256" "$out.sha256"
  install -m 0444 -o root -g root "$build/persona/persona.json" "$base_dir/ubuntu-desktop.persona.json"
  bash "$sandbox_dir/seal-linux-base.sh" seal
  python3 -I "$sandbox_dir/image-inventory.py" --route linux-sandbox --image default --disk "$out" || echo "image inventory not written" >&2
  log "done: $out ($(cut -c1-16 "$out.sha256"))"
}

if [[ ! -s $build/persona/persona.json ]]; then
  rm -rf -- "$build/persona"
  # The persona's "now" is the build's yesterday, so its newest file, mail
  # and visit are a day old whenever the image is rebuilt.
  python3 -I "$sandbox_dir/realism/generate_persona.py" --seed "$seed" --os ubuntu --out "$build/persona" \
    --reference "$(date -u -d 'yesterday 17:00' +%FT%H:00:00Z)"
fi
case $from_stage in
  fetch)
    stage_fetch
    stage_packages
    stage_realism
    stage_finish
    ;;
  packages)
    stage_packages
    stage_realism
    stage_finish
    ;;
  realism)
    stage_realism
    stage_finish
    ;;
  finish) stage_finish ;;
esac
