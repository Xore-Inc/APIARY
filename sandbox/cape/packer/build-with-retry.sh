#!/usr/bin/env bash
# build-with-retry.sh — wraps `packer build` for win11-cape.pkr.hcl with
# automatic retry on failure.
#
# Adapted from sandbox/windows/packer/build-with-retry.sh (#194's own retry
# reasoning applies unchanged: packer's WinRM communicator treats some
# transport-level errors as fatal on the first occurrence despite logging
# them with the same "Retryable error:" prefix used for errors it does
# retry). Differences from that file:
#
#   * starts pxe/unplug-pxe-after-delay.sh (shared, see win11-cape.pkr.hcl's
#     own pxe_dir comment for why it's not duplicated) pointed at THIS
#     build's own QMP socket before each attempt, and kills it after --
#     win11-analysis.pkr.hcl's own build never needed this script to start
#     it, because whoever runs that build has always started it by hand
#     alongside; wrapping it here means this build doesn't depend on a
#     human remembering to do that a second time for a second vm_name.
#   * vm_name/output/checksum-file naming: win11-cape, not win11-analysis
#   * builds into $BUILD_ROOT/out and leaves the result there with its
#     .sha256 (#4049): the golden directory is a read-only mount now, and
#     installing the image is a separate, checked step
#     (install-host.sh --golden-only --golden-from ...).
#   * reads the sandbox-only guest password from a root-only file into
#     PKR_VAR_winrm_pass (never a command-line argument, never committed).
#   * optionally runs activation-proxy.py for the activation step
#     (ACTIVATION=1, the default), see win11-cape.pkr.hcl's header.
#
# Environment (defaults in brackets; the runbook,
# docs/sandbox/cape/golden-image-rebuild.md, is the full procedure):
#   BUILD_ROOT     [/var/lib/apiary-cape-build] root-only build area
#   PASSWORD_FILE  [/etc/apiary/cape-guest-analyst] root:root 0600
#   ISO_PATH       [the template's iso_path default]
#   QEMU_BINARY    [/usr/libexec/qemu-kvm if present]
#   OVMF_CODE / OVMF_VARS  [EL or Debian non-secboot pair, whichever exists]
#   ACTIVATION     [1] 0 skips activation
#
# NOT pxe/unplug-pxe-on-reset.sh (tried first, 2026-08-07): its own
# device_del approach needs QEMU hotplug support, which q35's implicit
# pcie.0 root bus does not provide -- confirmed live, "Bus 'pcie.0' does
# not support hotplugging", exactly the failure unplug-pxe-after-delay.sh's
# own header already documents discovering and designing around (set_link
# + eject, neither of which needs hotplug at all). Direct instruction: use
# the fixed-delay script, 120s.
#
# Usage: sudo build-with-retry.sh <iso_checksum> [max_attempts]
set -euo pipefail

checksum="${1:?usage: build-with-retry.sh <iso_checksum> [max_attempts]}"
max_attempts="${2:-3}"
dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[[ ${EUID} -eq 0 ]] || { echo "Run as root (the password file and build area are root-only)" >&2; exit 1; }

build_root="${BUILD_ROOT:-/var/lib/apiary-cape-build}"
password_file="${PASSWORD_FILE:-/etc/apiary/cape-guest-analyst}"
staging_dir="$build_root/out"
vm_name="win11-cape"
staged_qcow2_path="$staging_dir/$vm_name.qcow2"
qmp_sock="/tmp/win11-cape-qmp.sock"
proxy_port=3128
proxy_guest_addr="10.0.5.4:$proxy_port"
proxy_log="$build_root/activation-proxy.log"

[[ -f $password_file && $(stat -c '%u %a' "$password_file") == "0 600" ]] ||
  { echo "need $password_file, root-owned, mode 0600 (the sandbox-only guest password)" >&2; exit 1; }
PKR_VAR_winrm_pass=$(head -n1 "$password_file")
[[ -n $PKR_VAR_winrm_pass && $PKR_VAR_winrm_pass != *[\<\>\&\"\'\$%]* ]] ||
  { echo "$password_file is empty or holds characters autounattend.xml cannot carry verbatim" >&2; exit 1; }
export PKR_VAR_winrm_pass
export PKR_VAR_output_dir="$staging_dir" PKR_VAR_offline_dir="$build_root/offline" PKR_VAR_pxe_dir="$build_root/pxe"
[[ -n ${ISO_PATH:-} ]] && export PKR_VAR_iso_path="$ISO_PATH"
if [[ -n ${QEMU_BINARY:-} ]]; then
  export PKR_VAR_qemu_binary="$QEMU_BINARY"
elif [[ -x /usr/libexec/qemu-kvm ]]; then
  export PKR_VAR_qemu_binary=/usr/libexec/qemu-kvm
fi
for pair in "${OVMF_CODE:-}:${OVMF_VARS:-}" /usr/share/edk2/ovmf/OVMF_CODE.fd:/usr/share/edk2/ovmf/OVMF_VARS.fd \
            /usr/share/OVMF/OVMF_CODE_4M.fd:/usr/share/OVMF/OVMF_VARS_4M.fd; do
  code=${pair%%:*} vars=${pair#*:}
  if [[ -n $code && -f $code && -f $vars ]]; then
    export PKR_VAR_efi_firmware_code="$code" PKR_VAR_efi_firmware_vars="$vars"
    break
  fi
done
for need in "$build_root/offline/python-3.11.9.exe" "$build_root/pxe/ipxe.efi" "$build_root/pxe/wimboot" "$build_root/pxe/boot.wim"; do
  [[ -f $need ]] || { echo "missing $need: stage the build area first (runbook)" >&2; exit 1; }
done
ls "$build_root"/offline/wheels/*.whl >/dev/null 2>&1 || { echo "missing $build_root/offline/wheels/*.whl" >&2; exit 1; }

proxy_pid=""
stop_proxy() { [[ -n $proxy_pid ]] && kill "$proxy_pid" 2>/dev/null; proxy_pid=""; }
trap stop_proxy EXIT
if [[ ${ACTIVATION:-1} == 1 ]]; then
  command -v ncat >/dev/null || { echo "ncat (nmap-ncat) is needed for the activation guestfwd" >&2; exit 1; }
  python3 -I "$dir/activation-proxy.py" --log "$proxy_log" --port "$proxy_port" &
  proxy_pid=$!
  export PKR_VAR_activation_proxy="$proxy_guest_addr"
  echo "=== activation-proxy.py on 127.0.0.1:$proxy_port (guest $proxy_guest_addr), log $proxy_log ==="
else
  export PKR_VAR_activation_proxy=""
fi

# The PXE build area's own copy of the unplug script (see pxe_dir in the
# template: a different ISO means a separate copy of sandbox/windows/packer/pxe).
unplug_script="$build_root/pxe/unplug-pxe-after-delay.sh"
unplug_delay=120
# ide1-cd0: confirmed against this build's own actual qemu command line
# (ide0-hd0 the disk, ide1-cd0 the Windows ISO, ide2-cd0 the autounattend
# CD) -- same drive ordering unplug-pxe-after-delay.sh's own header
# documents verifying for win11-analysis.pkr.hcl, since both templates
# attach drives in the same iso_url + cd_files order.
unplug_iso_device="ide1-cd0"

# packer resolves cd_files entries (autounattend.xml) relative to its own
# working directory, not the .hcl file's location -- same gotcha
# win11-analysis.pkr.hcl's own build-with-retry.sh already documents.
cd "$dir"

attempt=1
while (( attempt <= max_attempts )); do
  echo "=== build-with-retry (cape): attempt ${attempt}/${max_attempts} starting $(date -u +%FT%TZ) ==="

  # Same socket-path staleness concern applies here as it did for the
  # event-driven script this replaced: the path isn't touched between
  # attempts, so a leftover file from a killed prior attempt could
  # otherwise be mistaken for a live one. Remove it first, then wait for
  # THIS attempt's qemu to actually create it before connecting.
  rm -f "$qmp_sock"

  unplug_pid=""
  if [[ -f "$unplug_script" ]]; then
    (
      for _ in $(seq 1 120); do
        [[ -S "$qmp_sock" ]] && break
        sleep 1
      done
      if [[ -S "$qmp_sock" ]]; then
        python3 "$unplug_script" "$qmp_sock" "$unplug_delay" "$unplug_iso_device"
      else
        echo "=== unplug-pxe-after-delay.sh: ${qmp_sock} never appeared within 120s -- not starting it, PXE NIC/ISO will not be disabled this attempt ===" >&2
      fi
    ) &
    unplug_pid=$!
    echo "=== unplug-pxe-after-delay.sh: waiting for ${qmp_sock}, then disabling pxenet0 + ejecting ${unplug_iso_device} after ${unplug_delay}s (wrapper pid ${unplug_pid}) ==="
  else
    echo "=== WARNING: ${unplug_script} not found -- PXE NIC will not be" \
         "disabled after boot; build may loop back into PXE on Setup's own restarts ===" >&2
  fi

  # Guaranteed-empty per Packer's own requirement -- rm -rf only ever
  # touches this dedicated staging path, never shared_dir itself.
  rm -rf "$staging_dir"

  build_ok=1
  packer build -var "iso_checksum=${checksum}" "$dir/win11-cape.pkr.hcl" 2>&1 | tee -a "$build_root/packer-build.log" || build_ok=0

  if [[ -n "$unplug_pid" ]]; then
    kill "$unplug_pid" 2>/dev/null || true
    wait "$unplug_pid" 2>/dev/null || true
  fi

  if [[ $build_ok -eq 1 ]]; then
    echo "=== build-with-retry (cape): attempt ${attempt} succeeded $(date -u +%FT%TZ) ==="
    if [[ -f "$staged_qcow2_path" ]]; then
      # Moved out of $staging_dir so the next run's top-of-loop rm -rf can
      # never delete a finished image.
      final="$build_root/$vm_name-$(date -u +%Y%m%dT%H%M%SZ).qcow2"
      mv -n "$staged_qcow2_path" "$final"
      rm -rf "$staging_dir"
      ( cd "$build_root" && sha256sum "$(basename "$final")" > "$final.sha256" )
      chmod 0400 "$final" "$final.sha256"
      echo "=== build-with-retry (cape): built $final ($(cut -c1-16 "$final.sha256")...) ==="
      echo "=== next: harden-defender-offline.sh $final, then install-host.sh --golden-only --golden-from $final (runbook) ==="
    else
      echo "=== build-with-retry (cape): WARNING: packer reported success but $staged_qcow2_path is missing, nothing moved ===" >&2
    fi
    exit 0
  fi
  echo "=== build-with-retry (cape): attempt ${attempt} failed $(date -u +%FT%TZ), $(( max_attempts - attempt )) attempt(s) left ==="
  attempt=$(( attempt + 1 ))
done

echo "=== build-with-retry (cape): all ${max_attempts} attempts failed ===" >&2
exit 1
