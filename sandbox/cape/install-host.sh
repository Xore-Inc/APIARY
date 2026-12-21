#!/usr/bin/env bash
# install-host.sh — CAPE on the homeserver (Rocky/EL 10), #4049.
#
# Installs CAPEv2 natively (upstream's installer/cape2.sh is apt-only), the
# repo's machinery/config/unit overrides, CAPE's INetSim and MongoDB, the
# read-only golden image, the win11-cape domain, the spool worker and its
# directories. Idempotent; re-run after `git pull`.
#
# Order matters for safety: the virbr-cape host isolation (bridge-isolation.sh,
# installed by sandbox/install-worker.sh) must verify before anything here can
# boot the guest, and capekvm.py re-runs that gate before every boot.
#
# Usage: sudo sandbox/cape/install-host.sh [--golden-from PATH [--eval-expires DATE]] [--golden-only]
#   --golden-from   a verified win11-cape.qcow2 to install as the golden image
#                   (with PATH.sha256 next to it); omitted when one is in place.
#                   The image it replaces is kept as a rollback copy under
#                   /var/dockge/sandbox/rollback (root, 0444, with .sha256).
#   --eval-expires  the image's Windows evaluation expiry (UTC, e.g.
#                   2027-02-28T01:50Z), written to win11-cape.qcow2.eval for
#                   the readiness probe (#4049).
#   --golden-only   only swap the golden image (and recreate the overlay);
#                   everything else, including starting the spool worker, is
#                   left as it is. The rebuild runbook uses this
#                   (docs/sandbox/cape/golden-image-rebuild.md).
#
# Pins (bump deliberately):
#   CAPE_COMMIT  CAPEv2 commit (upstream master, 2026-12-18)
#   UV_VERSION   uv release; CAPEv2 >= 2026-10 needs Python 3.14, which EL10
#                does not ship, so uv installs a managed CPython 3.14

set -euo pipefail

[[ ${EUID} -eq 0 ]] || {
  echo "Run as root" >&2; exit 1
}
script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
sandbox_dir=$(cd -- "$script_dir/.." && pwd)
CAPE_COMMIT=${CAPE_COMMIT:-358794afa1c664152fb6ad56650b364f584d3134}
UV_VERSION=${UV_VERSION:-0.13.10}
cape_root=/opt/CAPEv2
uv_python=/usr/local/share/uv/python
golden_dir=/var/dockge/sandbox/golden-images
vms_dir=/var/dockge/sandbox/vms
golden=$golden_dir/win11-cape.qcow2
libexec=/usr/local/libexec/honeypot-cape
rollback_dir=/var/dockge/sandbox/rollback
golden_from=
eval_expires=
golden_only=0
while (($#)); do
  case $1 in
    --golden-from)
      golden_from=${2:?}; shift
      ;;
    --eval-expires)
      eval_expires=${2:?}; shift
      ;;
    --golden-only) golden_only=1 ;;
    *)
      echo "Usage: $0 [--golden-from PATH [--eval-expires DATE]] [--golden-only]" >&2; exit 2
      ;;
  esac
  shift
done
[[ -z $eval_expires || $eval_expires =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}Z$ ]] ||
  {
    echo "--eval-expires wants YYYY-MM-DDTHH:MMZ" >&2; exit 2
  }
((golden_only == 0)) || [[ -n $golden_from ]] || {
  echo "--golden-only needs --golden-from" >&2; exit 2
}

gate=/usr/local/libexec/honeypot-sandbox/bridge-isolation.sh
[[ -x $gate ]] || {
  echo "Run sandbox/install-worker.sh first: it installs the bridge isolation CAPE requires" >&2; exit 1
}

if ((golden_only == 0)); then
  echo "== packages"
  dnf -q -y install git tcpdump swtpm python3-devel libvirt-devel libxml2-devel libxslt-devel \
    openssl-devel libffi-devel zlib-devel libjpeg-turbo-devel ssdeep-devel p7zip unzip wireshark-cli >/dev/null

  echo "== uv $UV_VERSION and CPython 3.14"
  if [[ $(/usr/local/bin/uv --version 2>/dev/null | awk '{print $2}') != "$UV_VERSION" ]]; then
    work=$(mktemp -d)
    trap 'rm -rf -- "$work"' EXIT
    base=https://github.com/astral-sh/uv/releases/download/$UV_VERSION
    (cd "$work" &&
      curl -sSfLO "$base/uv-x86_64-unknown-linux-gnu.tar.gz" &&
      curl -sSfLO "$base/uv-x86_64-unknown-linux-gnu.tar.gz.sha256" &&
      sha256sum -c uv-x86_64-unknown-linux-gnu.tar.gz.sha256 &&
      tar xzf uv-x86_64-unknown-linux-gnu.tar.gz)
    install -m 0755 -o root -g root "$work/uv-x86_64-unknown-linux-gnu/uv" "$work/uv-x86_64-unknown-linux-gnu/uvx" /usr/local/bin/
  fi
  install -d -m 0755 "$uv_python"
  UV_PYTHON_INSTALL_DIR=$uv_python /usr/local/bin/uv python install 3.14 >/dev/null
  chmod -R a+rX "$uv_python"

  echo "== cape user"
  getent group cape >/dev/null || groupadd --system cape
  id cape >/dev/null 2>&1 || useradd --system --gid cape --home-dir /home/cape --create-home --shell /usr/sbin/nologin cape
  usermod -aG kvm,libvirt cape

  echo "== CAPEv2 $CAPE_COMMIT"
  as_cape() { runuser -u cape -- env HOME=/home/cape UV_PYTHON_INSTALL_DIR="$uv_python" UV_PYTHON_DOWNLOADS=never UV_LINK_MODE=copy "$@"; }
  if [[ ! -d $cape_root/.git ]]; then
    git clone -q https://github.com/kevoreilly/CAPEv2.git "$cape_root"
  fi
  chown -R cape:cape "$cape_root"
  # The tree belongs to cape, so git runs as cape (root's git refuses a
  # repository another user owns).
  as_cape git -C "$cape_root" fetch -q origin "$CAPE_COMMIT" 2>/dev/null || as_cape git -C "$cape_root" fetch -q --unshallow origin 2>/dev/null || true
  as_cape git -C "$cape_root" -c advice.detachedHead=false checkout -q "$CAPE_COMMIT"
  (cd "$cape_root" && as_cape /usr/local/bin/uv sync --locked --no-install-project --inexact --python 3.14 -q)
  libvirt_version=$(rpm -q --qf '%{VERSION}' libvirt-devel)
  (cd "$cape_root" && as_cape /usr/local/bin/uv pip install -q --python "$cape_root/.venv/bin/python" "libvirt-python==$libvirt_version")

  # CAPE ships without its detection content: no signatures (so no malscore) and
  # no community YARA. Fetched on the host (never the guest) from CAPE's community
  # repository; -f answers its per-file prompt, -w rewrites. Files core-tracked in
  # CAPEv2 itself are kept (utils/community.py skips them without --shadow-core).
  echo "== CAPE community signatures and YARA"
  (cd "$cape_root" && as_cape /usr/local/bin/uv run --no-sync python utils/community.py -s -data -f -w >/dev/null)

  echo "== APIARY overrides (machinery, config, units)"
  overrides=$script_dir/capev2-overrides
  install -m 0644 -o cape -g cape "$overrides/modules/machinery/capekvm.py" "$cape_root/modules/machinery/capekvm.py"
  install -m 0644 -o cape -g cape "$overrides/conf/capekvm.conf" "$cape_root/conf/capekvm.conf"
  for dir in "$overrides"/conf/*.conf.d; do
    name=$(basename "$dir")
    install -d -m 0755 -o cape -g cape "$cape_root/conf/$name"
    for conf in "$dir"/*.conf; do
      install -m 0644 -o cape -g cape "$conf" "$cape_root/conf/$name/$(basename "$conf")"
    done
  done
  # #4370: APIARY's analyzer module (the host pauses/resumes CAPE's human module).
  install -m 0644 -o cape -g cape "$overrides/analyzer/windows/modules/auxiliary/apiary_hostkeys.py" \
    "$cape_root/analyzer/windows/modules/auxiliary/apiary_hostkeys.py"
  # #4182: the dialog and click watcher (real mouse input).
  install -m 0644 -o cape -g cape "$overrides/analyzer/windows/modules/auxiliary/apiary_clicker.py" \
    "$cape_root/analyzer/windows/modules/auxiliary/apiary_clicker.py"
  # CAPE's sniffer runs tcpdump as `cape`. A private copy with the two capture
  # capabilities, executable by the cape group only, instead of upstream's
  # setcap on the system tcpdump (which would let every local user sniff).
  # CAPE checks for a `pcap` group owning its tcpdump; only cape is in it.
  getent group pcap >/dev/null || groupadd --system pcap
  usermod -aG pcap cape
  install -d -m 0755 "$libexec"
  install -m 0750 -o root -g pcap "$(command -v tcpdump)" "$libexec/tcpdump"
  setcap cap_net_raw,cap_net_admin=eip "$libexec/tcpdump"
  sed -i "s|^tcpdump = .*|tcpdump = $libexec/tcpdump|" "$cape_root/conf/auxiliary.conf.d/50-apiary.conf"
  for unit in cape.service cape-processor.service cape-rooter.service cape-web.service; do
    install -m 0644 -o root -g root "$overrides/systemd/$unit" "/etc/systemd/system/$unit"
  done
  install -m 0440 -o root -g root "$script_dir/honeypot-cape-isolation.sudoers" /etc/sudoers.d/honeypot-cape-isolation
  visudo -cqf /etc/sudoers.d/honeypot-cape-isolation

  echo "== virbr-cape: network definition and isolation"
  # shellcheck source=../isolation-lib.sh
  . "$sandbox_dir/isolation-lib.sh"
  redefine_idle_network cape "$script_dir/network.xml" virbr-cape
  "$gate" apply cape
  "$gate" verify cape

  echo "== CAPE INetSim (10.40.50.2), DHCP (10.40.50.3) and MongoDB (127.0.0.1:27018)"
  install -m 0644 -o root -g root "$script_dir/cape-inetsim.compose.yml" "$script_dir/cape-inetsim.conf" "$script_dir/cape-dhcp.pl" "$libexec/"
  install -m 0644 -o root -g root "$script_dir/compose.yml" "$libexec/mongo.compose.yml"
  install -d -m 0700 -o root -g root /var/lib/honeypot-cape/inetsim
  install -m 0644 -o root -g root "$script_dir/honeypot-cape-inetsim.service" /etc/systemd/system/honeypot-cape-inetsim.service
  if ! docker image inspect honeypot-sandbox-inetsim:local >/dev/null 2>&1; then
    docker build -t honeypot-sandbox-inetsim:local "$sandbox_dir/windows/gateway/inetsim"
  fi
  # MongoDB is the swarm stack `cape-mongo` (#3587, swarm/stacks/cape-mongo),
  # deployed through Arcane (`ops/swarm/stackctl.py ensure cape-mongo`).
  # mongo.compose.yml above is only its legacy rollback definition. The stack
  # mounts this volume by name and never creates it.
  docker volume inspect cape_cape-mongo-data >/dev/null 2>&1 ||
    docker volume create cape_cape-mongo-data >/dev/null
  if timeout 3 bash -c '</dev/tcp/127.0.0.1/27018' 2>/dev/null; then
    echo "cape-mongo stack answers on 127.0.0.1:27018"
  else
    echo "WARNING: nothing answers on 127.0.0.1:27018 -- deploy the cape-mongo stack (ops/swarm/stackctl.py ensure cape-mongo)" >&2
  fi

fi # golden_only skips the stack above

echo "== golden image (read-only) and overlay directory"
install -d -m 0755 -o root -g root /var/dockge/sandbox "$golden_dir"
install -d -m 0770 -o cape -g qemu "$vms_dir"
semanage_contexts=$(semanage fcontext -l)
grep -qF "$golden_dir(/.*)?" <<<"$semanage_contexts" || semanage fcontext -a -t virt_content_t "$golden_dir(/.*)?"
grep -qF "$vms_dir(/.*)?" <<<"$semanage_contexts" || semanage fcontext -a -t virt_image_t "$vms_dir(/.*)?"
mount_unit=$(systemd-escape -p --suffix=mount "$golden_dir")
if [[ -n $golden_from ]]; then
  [[ -r $golden_from && -r $golden_from.sha256 ]] || {
    echo "need $golden_from and $golden_from.sha256" >&2; exit 1
  }
  want=$(awk '{print $1}' "$golden_from.sha256")
  [[ $(virsh domstate win11-cape 2>/dev/null) != running ]] || {
    echo "win11-cape is running; not swapping its golden image" >&2; exit 1
  }
  systemctl stop "$mount_unit" 2>/dev/null || true
  cp --sparse=always "$golden_from" "$golden.new"
  [[ $(sha256sum "$golden.new" | awk '{print $1}') == "$want" ]] || {
    rm -f "$golden.new"
    echo "golden image checksum mismatch" >&2; exit 1
  }
  if [[ -f $golden ]]; then
    old=$(sha256sum "$golden" | awk '{print $1}')
    if [[ $old != "$want" ]]; then
      install -d -m 0755 -o root -g root "$rollback_dir"
      keep="$rollback_dir/win11-cape.$(date -u +%Y%m%dT%H%M%SZ).${old:0:12}.qcow2"
      mv "$golden" "$keep"
      [[ -f $golden.eval ]] && mv "$golden.eval" "$keep.eval"
      printf '%s  %s\n' "$old" "$(basename "$keep")" >"$keep.sha256"
      chown root:root "$keep"*
      chmod 0444 "$keep"*
      echo "previous golden image kept as $keep"
    fi
  fi
  mv -f "$golden.new" "$golden"
  printf '%s  %s\n' "$want" "$(basename "$golden")" >"$golden.sha256"
  rm -f "$golden.eval"
fi
if [[ -n $eval_expires ]]; then
  systemctl stop "$mount_unit" 2>/dev/null || true
  printf 'expires_utc=%s\n' "$eval_expires" >"$golden.eval"
fi
[[ -f $golden ]] || {
  echo "no golden image at $golden (pass --golden-from)" >&2; exit 1
}
systemctl stop "$mount_unit" 2>/dev/null || true
chown root:root "$golden" "$golden.sha256" "$golden.eval" 2>/dev/null || true
chmod 0444 "$golden" "$golden.sha256" "$golden.eval" 2>/dev/null || true
restorecon -RF /var/dockge/sandbox
sed "s|/var/lib/honeypot-sandbox/base|$golden_dir|g; s|Linux sandbox base image|CAPE golden image|; s|honeypot-sandbox-worker.service honeypot-sandbox-worker.path|cape.service|; s|RequiresMountsFor=.*|RequiresMountsFor=/var/dockge/sandbox|" \
  "$sandbox_dir/honeypot-sandbox-base.mount" >"/etc/systemd/system/$mount_unit"
systemctl daemon-reload
systemctl enable --now "$mount_unit" >/dev/null
[[ ,$(findmnt -n -o OPTIONS --mountpoint "$golden_dir"), == *,ro,* ]] || {
  echo "$golden_dir is not read-only" >&2; exit 1
}

if ((golden_only)); then
  [[ $(virsh domstate win11-cape 2>/dev/null) != running ]] || {
    echo "win11-cape is running; overlay left alone" >&2; exit 1
  }
  rm -f -- "$vms_dir/win11-cape.qcow2"
  runuser -u cape -- qemu-img create -q -f qcow2 -F qcow2 -b "$golden" "$vms_dir/win11-cape.qcow2"
  echo "golden image $(cut -c1-16 "$golden.sha256")... installed read-only; overlay recreated"
  exit 0
fi

echo "== win11-cape domain"
# The repo XML has no UUID; libvirt refuses to redefine an existing domain
# without its own, so the live one is carried over.
domain_xml=$(mktemp)
uuid=$(virsh domuuid win11-cape 2>/dev/null || true)
if [[ -n $uuid ]]; then
  sed "0,/<\/name>/s//<\/name>\n  <uuid>$uuid<\/uuid>/" "$script_dir/win11-cape-kvm.xml" >"$domain_xml"
else
  cp "$script_dir/win11-cape-kvm.xml" "$domain_xml"
fi
# #4182: SMBIOS type 4 names the host's CPU (the guest sees it through host-passthrough).
cpu_model=$(awk -F': ' '/^model name/ {gsub(/[,&<>]/, "", $2); gsub(/ +/, " ", $2); print $2; exit}' /proc/cpuinfo)
sed -i "s|@HOST_CPU_MODEL@|${cpu_model:-Intel(R) Core(TM) i7-12700 CPU @ 2.10GHz}|" "$domain_xml"
[[ $(virsh domstate win11-cape 2>/dev/null) != running ]] || {
  echo "win11-cape is running; not redefining it" >&2; exit 1
}
virsh define "$domain_xml" >/dev/null
rm -f -- "$domain_xml"
rm -f -- "$vms_dir/win11-cape.qcow2"
runuser -u cape -- qemu-img create -q -f qcow2 -F qcow2 -b "$golden" "$vms_dir/win11-cape.qcow2"

echo "== spool worker"
install -d -m 0755 -o root -g root /opt/honeypot-cape/worker
install -m 0755 -o root -g root "$script_dir/worker/cape-worker.py" /opt/honeypot-cape/worker/cape-worker.py
install -d -m 0755 /var/lib/honeypot-cape /var/lib/honeypot-cape/requests
install -d -m 0770 -o root -g root /var/lib/honeypot-cape/requests/pending
install -d -m 0750 -o root -g root /var/lib/honeypot-cape/results
# The dashboard backend writes requests and reads results as uid 65534.
setfacl -m u:65534:rwx,d:u:65534:rwx /var/lib/honeypot-cape/requests/pending
setfacl -m u:65534:rx,d:u:65534:rx /var/lib/honeypot-cape/results
if [[ ! -e /etc/default/honeypot-cape ]]; then
  install -m 0644 -o root -g root "$script_dir/worker/honeypot-cape.default.example" /etc/default/honeypot-cape
fi
for unit in honeypot-cape-worker.service honeypot-cape-worker.path; do
  install -m 0644 -o root -g root "$script_dir/worker/$unit" "/etc/systemd/system/$unit"
done

echo "== start"
install -m 0644 -o root -g root "$script_dir/91-apiary-inotify.conf" /etc/sysctl.d/91-apiary-inotify.conf
sysctl -q -p /etc/sysctl.d/91-apiary-inotify.conf
systemctl daemon-reload
systemctl enable --now honeypot-cape-inetsim.service cape-rooter.service
# The scheduler creates CAPE's SQLite schema; starting the processor and web
# at the same moment on a fresh database races it ("table ... already exists").
systemctl enable --now cape.service
for _ in $(seq 1 30); do
  [[ -s $cape_root/db/cuckoo.db ]] && break
  sleep 2
done
systemctl enable --now cape-processor.service cape-web.service
systemctl enable --now honeypot-cape-worker.path
# #4459: a running path unit keeps its old watch after daemon-reload; restart it so a
# changed trigger (PathExistsGlob on requests/pending/*.request) takes effect.
systemctl restart honeypot-cape-worker.path
"$gate" verify cape >/dev/null && echo "virbr-cape isolation: PASS"
echo "CAPE installed. Prove isolation from inside the guest before any sample:"
echo "  sudo sandbox/cape/verify-cape-isolation.sh --guest --evidence DIR"
