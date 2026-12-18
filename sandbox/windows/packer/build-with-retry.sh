#!/usr/bin/env bash
# build-with-retry.sh — wraps `packer build` for win11-analysis.pkr.hcl with
# automatic retry on failure.
#
# Why: packer's WinRM communicator treats some transport-level errors as
# fatal on the very first occurrence, despite logging them with the same
# "Retryable error:" prefix used for errors it genuinely does retry (a plain
# TCP connection reset survived dozens of times across builds this same repo
# has already hardened against — see win11-analysis.pkr.hcl's
# valid_exit_codes comments for the reboot-kill exit-code incidents). One of
# these — "http response error: 401 - invalid content type" — killed a
# healthy, steadily-progressing build 4h20m in on 2026-08-01, immediately
# after a provisioner script had already exited 0 (see issue #194). Nothing
# in the guest script caused it: 03-flarevm-wait.ps1 makes no HTTP calls of
# its own: this is packer's own WinRM communicator hitting a bad poll
# response. There is no packer-level retry/backoff knob for this specific
# error class (winrm_timeout only governs the *initial* connect wait), so
# the fix lives at the process level: retry the whole build, since packer's
# own failure cleanup already deletes the output directory, there is no
# partial state to resume from anyway.
#
# Usage: build-with-retry.sh <iso_checksum> [max_attempts]
#   iso_checksum   passed straight through as packer's -var iso_checksum
#   max_attempts   default 3 (each attempt can take several hours; this
#                  bounds the total unattended time before giving up rather
#                  than retrying forever)
set -euo pipefail

checksum="${1:?usage: build-with-retry.sh <iso_checksum> [max_attempts]}"
max_attempts="${2:-3}"
dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
iso_path="/var/dockge/sandbox/isos/Win11_Eval_x64.iso"
qmp_sock="/tmp/win11-analysis-qmp.sock"
unplug_script="$dir/pxe/unplug-pxe-on-reset.sh"
eject_script="$dir/pxe/unplug-pxe-when-idle.sh"

# This is the 4th time a rebuild has silently boot-looped/fallen through to
# the flaky CD path (#288) because two manual companion steps this script
# never enforced were skipped on a fresh checkout/host: pxe/prepare-pxe.sh
# was never run (so the PXE NIC has nothing to serve -- OVMF silently falls
# through its NVRAM boot order to CD-ROM the instant PXE/DHCP/TFTP comes up
# empty, no error, indistinguishable from a real CD-boot regression without
# actually watching the guest screen), and pxe/unplug-pxe-on-reset.sh was
# never started alongside packer (so Windows Setup's own self-triggered
# restarts re-trigger PXE forever instead of continuing the disk-resident
# install -- win11-cape's own build-with-retry.sh already wraps its
# equivalent unplug script for exactly this reason; win11-analysis's never
# did, on the assumption "whoever runs this build starts it by hand," which
# is precisely the assumption that keeps not holding). Both are now
# enforced here instead of documented and hoped for.
#
# A 5th, related failure was found and fixed live rebuilding
# win11-analysis.qcow2 for #1123 with the above two fixes already in place:
# once pxenet0 is gone, neither it nor the install ISO (ide1-cd0) has an
# explicit bootindex (packer generates both drives itself; qemuargs can't
# safely inject a property into a drive it also auto-adds), so which one
# firmware tries on the guest's *next* self-triggered reset is unspecified.
# A reset landed back on the ISO instead of the now-bootable disk, and
# Setup -- booting fresh and finding an existing install on the target
# disk -- asked whether to reinstall from scratch, which would have wiped
# the whole build. This is exactly what #953 already found and designed a
# fix for (an idle-gated ISO eject) but never landed in this file.
# pxe/unplug-pxe-when-idle.sh is that fix, ported for real this time.
#
# prepare-pxe.sh's own file-existence guards make it cheap to call every
# time (a no-op past the first run on a given host), so no separate
# "already prepared?" check is needed here.
echo "=== build-with-retry: ensuring PXE staging is ready (pxe/prepare-pxe.sh) ==="
"$dir/pxe/prepare-pxe.sh" "$iso_path"

# #86: packer-golden-image-guide.md has described win11-analysis.qcow2.sha256
# as part of the storage layout since before any golden image existed to
# checksum. Nothing ever wrote it. The golden image is the root of trust for
# every detonation guest -- every sample run inherits whatever is in it -- so
# an unverified multi-GB file sitting on a shared spindle for months between
# rebuilds is exactly the thing worth hashing. Written here, right after a
# successful build, rather than as a separate manual step someone has to
# remember to run.
output_dir="/var/dockge/sandbox/golden-images"
vm_name="win11-analysis"
qcow2_path="$output_dir/$vm_name.qcow2"

# packer's qemu builder refuses to run if output_directory already exists --
# unconditionally, not just if vm_name.qcow2 specifically is already there.
# output_dir is *shared* with win11-cape.qcow2/win11-ghosts.qcow2 (and this
# script's own previous win11-analysis.qcow2), so it always already exists
# past the very first golden-image build this host ever did: every rebuild
# from here on hits "Output directory '...' already exists. It must not
# exist." instantly, before a VM ever boots. This is not one of the
# transport-level errors the retry loop above exists for -- it's the same
# permanent config error on every attempt, and looks identical in the log to
# "still trying" unless you're watching wall-clock time per attempt (see
# build-supervisor.sh's fast-fail guard, added after exactly this: a whole
# batch burning hours on hundreds of sub-minute attempts). Fixed at the
# source: build into a scratch directory that starts empty on every attempt,
# then move just the new artifact into the shared directory afterward --
# leaves win11-cape.qcow2/win11-ghosts.qcow2 untouched.
build_output_dir="$output_dir/.build-tmp-${vm_name}"
rm -rf "$build_output_dir"

# packer resolves cd_files entries (autounattend.xml) relative to its own
# working directory, not the .hcl file's location -- confirmed live:
# running this script from anywhere other than $dir made every attempt fail
# instantly with "Bad CD disk file 'autounattend.xml': stat: no such file or
# directory" instead of a real build, which a naive retry-forever wrapper
# read as "still trying" for hours. cd here so the script is invocation-
# directory-independent instead of relying on every caller to cd first.
cd "$dir"

attempt=1
while ((attempt <= max_attempts)); do
  echo "=== build-with-retry: attempt ${attempt}/${max_attempts} starting $(date -u +%FT%TZ) ==="
  # packer deletes build_output_dir itself on a failed attempt (see the
  # comment above the retry loop's own reasoning), but rm -rf it again
  # defensively -- a killed/timed-out attempt (e.g. build-supervisor.sh's
  # own retries) may not have run packer's own cleanup path.
  rm -rf "$build_output_dir"

  # The socket path isn't touched between attempts, so a leftover file from
  # a killed prior attempt could otherwise be mistaken for a live one by the
  # wait loop below. Remove it first, then wait for THIS attempt's qemu to
  # actually create it before connecting -- same pattern win11-cape's own
  # build-with-retry.sh already uses for its equivalent unplug script.
  rm -f "$qmp_sock"
  unplug_pid=""
  if [[ -x "$unplug_script" ]]; then
    (
      # 300s, not 120s: packer's own pre-boot setup (ISO checksum over a
      # ~7GB file, xorriso CD creation, port negotiation) can genuinely
      # take longer than 120s on its own, and takes longer still if a
      # just-killed prior attempt's packer process hasn't released its
      # port reservation yet -- confirmed live, a stale packer process from
      # a manually-killed attempt held port 5999 long enough that this
      # wait loop gave up before qemu ever started, silently leaving a
      # whole attempt with no unplug watcher running at all.
      for _ in $(seq 1 300); do
        [[ -S "$qmp_sock" ]] && break
        sleep 1
      done
      if [[ -S "$qmp_sock" ]]; then
        python3 "$unplug_script" "$qmp_sock"
      else
        echo "=== unplug-pxe-on-reset.sh: ${qmp_sock} never appeared within 300s -- not starting it, PXE NIC will not be unplugged this attempt ===" >&2
      fi
    ) &
    unplug_pid=$!
    echo "=== unplug-pxe-on-reset.sh: waiting for ${qmp_sock}, will unplug pxenet0 on the guest's first reset (wrapper pid ${unplug_pid}) ==="
  else
    echo "=== WARNING: ${unplug_script} not found or not executable -- PXE NIC will not be unplugged after boot; build may loop back into PXE on Setup's own restarts ===" >&2
  fi

  eject_pid=""
  if [[ -x "$eject_script" ]]; then
    (
      for _ in $(seq 1 300); do
        [[ -S "$qmp_sock" ]] && break
        sleep 1
      done
      if [[ -S "$qmp_sock" ]]; then
        python3 "$eject_script" "$qmp_sock"
      else
        echo "=== unplug-pxe-when-idle.sh: ${qmp_sock} never appeared within 300s -- not starting it, install ISO will not be ejected this attempt ===" >&2
      fi
    ) &
    eject_pid=$!
    echo "=== unplug-pxe-when-idle.sh: waiting for ${qmp_sock}, will eject the install ISO once Setup is done reading it (wrapper pid ${eject_pid}) ==="
  else
    echo "=== WARNING: ${eject_script} not found or not executable -- install ISO will not be ejected; a later reset may boot it instead of the disk and offer to reinstall from scratch ===" >&2
  fi

  build_ok=1
  packer build -var "iso_checksum=${checksum}" -var "output_dir=${build_output_dir}" "$dir/win11-analysis.pkr.hcl" || build_ok=0

  if [[ -n "$unplug_pid" ]]; then
    kill "$unplug_pid" 2>/dev/null || true
    wait "$unplug_pid" 2>/dev/null || true
  fi
  if [[ -n "$eject_pid" ]]; then
    kill "$eject_pid" 2>/dev/null || true
    wait "$eject_pid" 2>/dev/null || true
  fi

  if [[ $build_ok -eq 1 ]]; then
    echo "=== build-with-retry: attempt ${attempt} succeeded $(date -u +%FT%TZ) ==="
    built_qcow2="$build_output_dir/$vm_name.qcow2"
    if [[ -f "$built_qcow2" ]]; then
      # #3018: verify the image's CONTENTS before it is promoted, and before
      # the checksum that certifies it. This runs the #100/#2023 check
      # (Regshot, FakeNet exe + config, Procmon, and the Inbox/Logs SMB
      # shares) that the provisioner's own comment claimed was enforced here
      # but which nothing actually ran: the only callers of
      # verify_golden_image_contents() were run_sample.py at detonation time
      # and kvm_manage.sh on a manual create/revert, so the first question
      # about a built image's completeness was asked at the first detonation
      # attempt against a clone of it. That is how the restored
      # win11-analysis.qcow2 got promoted: built 2026-08-05, three days
      # before #956 renamed 'Samples' to 'Inbox', so it shipped with no
      # 'Inbox' share, passed its own checksum, and only failed once
      # something tried to use it. A failed build is a re-run; an incomplete
      # golden image is a restore-from-backup and a code change.
      #
      # Deliberately not skippable. A check that could not run is not a check
      # that passed (#2023), and an opt-out here would be a one-flag bypass of
      # the only thing standing between a bad build and every detonation guest
      # cloned from it.
      echo "=== build-with-retry: verifying $built_qcow2 contents before promotion ==="
      if ! bash "$dir/verify-built-image-contents.sh" "$built_qcow2"; then
        echo "=== build-with-retry: content check FAILED -- refusing to promote the image ===" >&2
        echo "=== build-with-retry: $qcow2_path left untouched, no .sha256 written ===" >&2
        echo "=== build-with-retry: the built image is left at $built_qcow2 for inspection ===" >&2
        exit 1
      fi
      echo "=== build-with-retry: moving $built_qcow2 -> $qcow2_path ==="
      mv -f "$built_qcow2" "$qcow2_path.new"
      mv -f "$qcow2_path.new" "$qcow2_path"
      echo "=== build-with-retry: writing $qcow2_path.sha256 ==="
      (cd "$output_dir" && sha256sum "$vm_name.qcow2" >"$vm_name.qcow2.sha256")
      rm -rf "$build_output_dir"
    else
      echo "=== build-with-retry: WARNING: packer reported success but $built_qcow2 is missing, no checksum written ===" >&2
    fi
    exit 0
  fi
  echo "=== build-with-retry: attempt ${attempt} failed $(date -u +%FT%TZ), $((max_attempts - attempt)) attempt(s) left ==="
  attempt=$((attempt + 1))
done

echo "=== build-with-retry: all ${max_attempts} attempts failed ===" >&2
exit 1
