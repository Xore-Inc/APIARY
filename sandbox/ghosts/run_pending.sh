#!/usr/bin/env bash
# Drain the GHOSTS sandbox request spool (#328).
#
# The dashboard writes {sha256}.request into GHOSTS_SANDBOX_REQUEST_DIR and
# never touches a hypervisor itself, same as every other Workbench backend
# (dashboard/sandbox_submit.go). A systemd path unit notices the new file and
# starts this script, which detonates each pending sample on win11-ghosts and
# writes windows-ghosts-<job>.json into GHOSTS_SANDBOX_RESULTS_DIR for the
# dashboard to read back (#327).
#
# Mirrors sandbox/windows/run_pending.sh exactly in shape: a non-blocking
# lock so overlapping path-unit triggers collapse into one drain, and a
# request that is moved out of the spool before it runs so a crash cannot
# replay it forever.
set -euo pipefail

request_dir=${GHOSTS_SANDBOX_REQUEST_DIR:-/var/lib/honeypot-ghosts-sandbox/requests/pending}
results_dir=${GHOSTS_SANDBOX_RESULTS_DIR:-/var/lib/honeypot-ghosts-sandbox/export}
# Same shared inbox sandbox/windows/process-windows-web-requests.sh already
# resolves into -- a sample submitted to windows-sandbox is already sitting
# here, so a GHOSTS submission for the same hash needs no second copy.
samples_dir=${GHOSTS_SANDBOX_SAMPLES_DIR:-/var/lib/honeypot-sandbox/inbox/samples}
orchestrator=${GHOSTS_SANDBOX_ORCHESTRATOR:-/usr/local/libexec/honeypot-sandbox/ghosts/orchestrate/run_sample.py}
lock_file=${GHOSTS_SANDBOX_LOCK:-/run/lock/honeypot-ghosts-sandbox-worker.lock}

# #4172: a worker started by CI (CI=true) never works on a live path.
if [[ ${CI:-} == true && ${APIARY_ALLOW_LIVE_PATHS:-} != 1 ]]; then
  live='^((/opt/stacks/apiary|/var/dockge|/mnt/usb-recovery|/etc/apiary|/var/lib/apiary|/var/lib/apiary-uploads)(/|$)|/var/lib/honeypot|/etc/honeypot|/run/honeypot|/run/lock/honeypot|/(ghidra|cape|windows-sandbox)-(requests|results))'
  for path in "$request_dir" "$results_dir" "$samples_dir" "$lock_file"; do
    if [[ $path =~ $live ]]; then
      echo "refusing live path under CI=true (#4172): $path" >&2
      exit 78
    fi
  done
fi

mkdir -p "$(dirname "$lock_file")"
exec 9>"$lock_file"
# #4459: wait a bounded time instead of giving up at once, so a trigger that
# arrives while another drain ends is not lost; the drain below also rescans
# the spool after its pass (requests written mid-drain were never seen).
if ! flock -w "${GHOSTS_SANDBOX_LOCK_WAIT_SECS:-60}" 9; then
  echo "worker lock busy for ${GHOSTS_SANDBOX_LOCK_WAIT_SECS:-60}s; the running drain rescans the spool" >&2
  exit 0
fi

mkdir -p "$request_dir" "$results_dir"
chmod 0700 "$request_dir" "$results_dir"

shopt -s nullglob

# The path unit only fires on spool changes, so a claim whose worker died
# mid-detonation (OOM kill, SIGKILL, host reboot) sits in *.request.running
# forever: no future spool change globs a *.request that no longer exists,
# and nothing else re-queues it. Mirrors sandbox/worker.sh's
# sweep_stranded_running (and sandbox/windows/run_pending.sh's own copy) --
# age the claim off its mtime and recover it before the drain loop below
# even looks at the queue.
sweep_stranded_claims() {
  local stale_secs=${GHOSTS_SANDBOX_STALE_RUNNING_SECS:-1800}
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

# #4459: list the spool again after each pass. A request written (and resolved by
# the web-requests handler) while this drain was busy was never seen, and its own
# trigger found the lock held. A later pass leaves a request whose sample is not
# there yet (the handler has not resolved it) instead of dropping it.
pass=0
while :; do
  pass=$((pass + 1))
  handled=0
  for request in "$request_dir"/*.request; do
    sha=$(basename "$request" .request)
    handled=$((handled + 1))

    if [[ ! $sha =~ ^[0-9a-f]{64}$ ]]; then
      echo "skipping malformed request: $(basename "$request")" >&2
      mv -f "$request" "$request.invalid"
      continue
    fi

    sample="$samples_dir/$sha"
    if [[ ! -f $sample ]]; then
      if ((pass > 1)); then
        handled=$((handled - 1))
        continue
      fi
      echo "sample $sha is not in $samples_dir — dropping request" >&2
      mv -f "$request" "$request.missing-sample"
      continue
    fi

    claimed="$request.running"
    mv -f "$request" "$claimed"

    echo "detonating $sha in ${VM_DOMAIN:-win11-ghosts} (WAN-permitted route)"
    if python3 "$orchestrator" --sample "$sample" --results-dir "$results_dir"; then
      rm -f "$claimed"
      processed=$((processed + 1))
    else
      mv -f "$claimed" "$request.failed"
      echo "detonation failed for $sha" >&2
    fi
  done
  ((handled)) || break
done

echo "ghosts sandbox worker: $processed request(s) processed"
