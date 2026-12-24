#!/usr/bin/env bash
# Drain the Windows sandbox request spool.
#
# The dashboard writes {sha256}.request into WINDOWS_SANDBOX_REQUEST_DIR and
# never touches a hypervisor itself (IMPLEMENTATION_PLAN.md §7.1). A systemd
# path unit notices the new file and starts this script, which detonates each
# pending sample in the Windows guest and writes {sha256}_sandbox.json into
# WINDOWS_SANDBOX_RESULTS_DIR for the dashboard to read back.
#
# Mirrors sandbox/worker.sh — the Linux equivalent — in the ways that matter:
# a non-blocking lock so overlapping path-unit triggers collapse into one
# drain, and a request that is moved out of the spool before it runs so a
# crash cannot replay it forever.
set -euo pipefail

request_dir=${WINDOWS_SANDBOX_REQUEST_DIR:-/windows-sandbox-requests}
results_dir=${WINDOWS_SANDBOX_RESULTS_DIR:-/windows-sandbox-results}
samples_dir=${WINDOWS_SANDBOX_SAMPLES_DIR:-/var/lib/honeypot-sandbox/inbox/samples}
orchestrator=${WINDOWS_SANDBOX_ORCHESTRATOR:-/usr/local/libexec/honeypot-sandbox/windows/orchestrate/run_sample.py}
lock_file=${WINDOWS_SANDBOX_LOCK:-/run/lock/honeypot-windows-sandbox-worker.lock}
# #320: cross-pipeline lock shared with sandbox/cape/worker/cape-worker.py.
# CAPE's guest and win11-sandbox both run as KVM/QEMU domains on this host
# (16 logical CPUs total, win11-sandbox alone already configured for 8
# vCPU -- see docs/sandbox/cape/IMPLEMENTATION_PLAN.md's Host Constraints).
# Decision: one host-wide lock, only one KVM-backed detonation at a time
# across BOTH pipelines, not just within this one. Held only around the
# actual detonation call below, not the whole drain loop, so an idle worker
# never blocks the other pipeline. Empty disables it.
#
# #2962: ${VAR:-default} treats an explicitly-empty override the same as
# unset, so `export WINDOWS_SANDBOX_KVM_SHARED_LOCK=""` (exactly what
# tests/test_run_pending_stale_claims.sh does, to stay hypervisor-free) fell
# through to the real production lock path instead of disabling it -- the
# comment above already documented "empty disables it" as the intent.
# ${VAR-default} (no colon) only substitutes when VAR is truly unset.
kvm_lock_file=${WINDOWS_SANDBOX_KVM_SHARED_LOCK-/run/lock/honeypot-kvm-detonation.lock}

# #4172: a worker started by CI (CI=true) never works on a live path.
if [[ ${CI:-} == true && ${APIARY_ALLOW_LIVE_PATHS:-} != 1 ]]; then
  live='^((/opt/stacks/apiary|/var/dockge|/mnt/usb-recovery|/etc/apiary|/var/lib/apiary|/var/lib/apiary-uploads)(/|$)|/var/lib/honeypot|/etc/honeypot|/run/honeypot|/run/lock/honeypot|/(ghidra|cape|windows-sandbox)-(requests|results))'
  for path in "$request_dir" "$results_dir" "$samples_dir" "$lock_file" "$kvm_lock_file"; do
    if [[ $path =~ $live ]]; then
      echo "refusing live path under CI=true (#4172): $path" >&2
      exit 78
    fi
  done
fi

# The path unit fires on every spool change, so several invocations can race
# during a burst. Only one may talk to the guest: a second concurrent
# detonation would revert the snapshot out from under the first.
mkdir -p "$(dirname "$lock_file")"
exec 9>"$lock_file"
# #4459: wait a bounded time instead of giving up at once, so a trigger that
# arrives while another drain ends is not lost; the drain below also rescans
# the spool after its pass (requests written mid-drain were never seen).
if ! flock -w "${WINDOWS_SANDBOX_LOCK_WAIT_SECS:-60}" 9; then
  echo "worker lock busy for ${WINDOWS_SANDBOX_LOCK_WAIT_SECS:-60}s; the running drain rescans the spool" >&2
  exit 0
fi

mkdir -p "$request_dir" "$results_dir"
chmod 0700 "$request_dir" "$results_dir"
# The backend (uid 65534) writes the markers and the importer reads the
# results: chmod above resets the ACL mask, so the grants are set again
# (#4227; the CAPE worker had the same reset, #4062).
setfacl -m u:65534:rwx,mask::rwx "$request_dir" 2>/dev/null || true
setfacl -m u:65534:rx,mask::rx,d:u:65534:r,d:mask::r "$results_dir" 2>/dev/null || true

shopt -s nullglob

# The path unit only fires on spool changes, so a claim whose worker died
# mid-detonation (OOM kill, SIGKILL, host reboot) sits in *.request.running
# forever: no future spool change globs a *.request that no longer exists,
# and nothing else re-queues it. Mirrors sandbox/worker.sh's
# sweep_stranded_running -- age the claim off its mtime and recover it
# before the drain loop below even looks at the queue. A live detonation
# only ever takes as long as this same guest's own run, so anything still
# claimed past the stale threshold has no living owner left to finish it.
sweep_stranded_claims() {
  local stale_secs=${WINDOWS_SANDBOX_STALE_RUNNING_SECS:-1800}
  local claimed name mtime age
  for claimed in "$request_dir"/*.request.running; do
    [[ -e $claimed ]] || continue
    name=$(basename "$claimed")
    mtime=$(stat -c %Y "$claimed" 2>/dev/null) || continue
    age=$(($(date +%s) - mtime))
    ((age >= stale_secs)) || continue
    echo "recovering stranded claim $name (age ${age}s >= ${stale_secs}s, no living worker)" >&2
    mv -f "$claimed" "${claimed%.running}.failed"
  done
}
sweep_stranded_claims

processed=0

# #4641: one real-network run at a time across the Linux and Windows routes
# (netgw.py: one egress gateway). A real-network request whose gateway the Linux
# route holds is left unclaimed in the spool, where the backend reads it as
# waiting, and the drain polls until the gateway is free, instead of failing at
# once. A request older than WINDOWS_SANDBOX_EGRESS_WAIT_SECS (the backend's 6 h
# queue cap, #4621) is no longer held back and fails as before.
netgw_py=${WINDOWS_SANDBOX_NETGW_PY:-/usr/local/libexec/honeypot-sandbox/netgw.py}
egress_wait_secs=${WINDOWS_SANDBOX_EGRESS_WAIT_SECS:-21600}
egress_poll_secs=${WINDOWS_SANDBOX_EGRESS_POLL_SECS:-15}
declare -A egress_announced=()
egress_holder_for() {
  local request=$1 mode mtime
  mode=$(jq -r '.options.network_mode // "isolated"' "$request" 2>/dev/null) || return 1
  case $mode in tor | guarded | proxy) ;; *) return 1 ;; esac
  mtime=$(stat -c %Y "$request" 2>/dev/null) || return 1
  (($(date +%s) - mtime < egress_wait_secs)) || return 1
  [[ -f $netgw_py ]] || return 1
  python3 -I "$netgw_py" egress-holder windows 2>/dev/null
}

# #4459: list the spool again after each pass. A request written (and resolved by
# the web-requests handler) while this drain was busy was never seen, and its own
# trigger found the lock held. Unresolved markers belong to the validator on
# every pass, including after a restart partway through a bounded batch.
while :; do
  handled=0
  waiting=0
  for request in "$request_dir"/*.request; do
    sha=$(basename "$request" .request)
    handled=$((handled + 1))

    # The dashboard validates the hash before writing, but this worker holds the
    # hypervisor credentials and re-checks rather than trusting the spool.
    if [[ ! $sha =~ ^[0-9a-f]{64}$ ]]; then
      echo "skipping malformed request: $(basename "$request")" >&2
      mv -f "$request" "$request.invalid"
      continue
    fi

    sample="$samples_dir/$sha"
    if [[ ! -f $sample ]]; then
      handled=$((handled - 1))
      continue
    fi

    # Claim the request before detonating. If the host dies mid-run the file is
    # already out of the spool, so the path unit will not hand the same sample
    # back on the next boot.
    holder=$(egress_holder_for "$request") || holder=""
    if [[ -n $holder ]]; then
      if [[ -z ${egress_announced[$sha]:-} ]]; then
        echo "leaving $sha unclaimed: the egress gateway is in use by the $holder sandbox (one real-network run at a time)" >&2
        egress_announced[$sha]=1
      fi
      waiting=$((waiting + 1))
      continue
    fi

    claimed="$request.running"
    mv -f "$request" "$claimed"

    # #4227: the claimed marker carries the run options (backend marker_body);
    # run_sample.py validates them again and picks the guest image from them.
    echo "detonating $sha (options from $(basename "$claimed"))"
    # #320's shared lock: block here, not skip -- a queued sample should
    # detonate once CAPE's current job finishes, not bail out and leave the
    # request stuck the way this worker's own non-blocking lock_file does.
    detonation_ok=1
    if [[ -n $kvm_lock_file ]]; then
      mkdir -p "$(dirname "$kvm_lock_file")"
      exec 8>"$kvm_lock_file"
      flock 8
      python3 "$orchestrator" --sample "$sample" --results-dir "$results_dir" --run-options "$claimed" || detonation_ok=0
      exec 8>&-
    else
      python3 "$orchestrator" --sample "$sample" --results-dir "$results_dir" --run-options "$claimed" || detonation_ok=0
    fi
    if [[ $detonation_ok -eq 1 ]]; then
      rm -f "$claimed"
      processed=$((processed + 1))
    else
      # Keep the evidence of a failed run next to the spool. An operator needs to
      # know a sample was accepted and never produced a report.
      mv -f "$claimed" "$request.failed"
      echo "detonation failed for $sha" >&2
    fi
  done
  ((handled)) || break
  # Only requests waiting for the egress gateway were left this pass.
  ((handled > waiting)) || sleep "$egress_poll_secs"
done

echo "windows sandbox worker: $processed request(s) processed"
