#!/usr/bin/env bash
set -euo pipefail

root=${SANDBOX_ROOT:-/var/lib/honeypot-sandbox}
# #4172: a worker started by CI (CI=true) never works on a live path.
if [[ ${CI:-} == true && ${APIARY_ALLOW_LIVE_PATHS:-} != 1 ]]; then
  live='^((/opt/stacks/apiary|/var/dockge|/mnt/usb-recovery|/etc/apiary|/var/lib/apiary|/var/lib/apiary-uploads)(/|$)|/var/lib/honeypot|/etc/honeypot|/run/honeypot|/run/lock/honeypot|/(ghidra|cape|windows-sandbox)-(requests|results))'
  for path in "$root" "${WORKER_LOCK:-/run/lock/honeypot-sandbox-worker.lock}"; do
    if [[ $path =~ $live ]]; then
      echo "refusing live path under CI=true (#4172): $path" >&2
      exit 78
    fi
  done
fi

# #4443: other holders take this lock for minutes or hours (the netgw gate in
# rebuild-netgw-images.sh, grow-desktop-disk.sh, an operator's maintenance
# flock). A worker that gave up at once lost its wake-up: the job stayed in
# inbox/queued/ and nothing started the worker again. Wait a short, bounded
# time (the run itself still needs the unit's TimeoutStartSec), then leave the
# job queued and exit 0. honeypot-sandbox-worker.path uses PathExistsGlob, so
# systemd starts the worker again as soon as this run ends while a job is still
# queued, about once per wait while the lock stays held, and the job runs as
# soon as the holder lets go.
exec 9>"${WORKER_LOCK:-/run/lock/honeypot-sandbox-worker.lock}"
if ! flock -w "${WORKER_LOCK_WAIT_SECS:-60}" 9; then
  echo "worker lock busy for ${WORKER_LOCK_WAIT_SECS:-60}s; leaving the queue for the next path trigger" >&2
  exit 0
fi
mkdir -p "$root/inbox"/{queued,running,completed,failed,samples} "$root/export"
chmod 0700 "$root/inbox"/{queued,running,completed,failed,samples}
# The dashboard backend and the ES importer read export/ as uid 65534 (#4024,
# #4041). chmod recomputes an ACL mask from the group bits, so the grant is
# reasserted after every mode change.
chmod 0750 "$root/export"
setfacl -m u:65534:rx,d:u:65534:rx,mask::rx "$root/export" 2>/dev/null || true
# The installed helpers; SANDBOX_LIBEXEC points the tests at stand-ins.
libexec=${SANDBOX_LIBEXEC:-/usr/local/libexec/honeypot-sandbox}
status_export=$libexec/status-export.py

# A job whose worker died mid-run (OOM kill, SIGKILL, the 20min
# TimeoutStartSec on honeypot-sandbox-worker.service, power loss) is moved
# into inbox/running/ but the process that would move it back out never
# gets to run again -- nothing re-queues it, so it sits there forever and
# status-export.py reports it as "running" indefinitely. Recover it here,
# unconditionally, before the drain loop below even looks at the queue:
# a single VM run is bounded by run-linux-sample.sh's own 240s host
# deadline plus export/Arkime overhead, so anything still in inbox/running/
# well past that has no living owner left to finish it.
sweep_stranded_running() {
  local stale_secs=${WORKER_STALE_RUNNING_SECS:-1800}
  local running name stem mtime age
  for running in "$root/inbox/running"/*.json; do
    [[ -e $running ]] || continue
    name=$(basename "$running")
    stem=${name%.json}
    mtime=$(stat -c %Y "$running" 2>/dev/null) || continue
    age=$(($(date +%s) - mtime))
    ((age >= stale_secs)) || continue
    echo "recovering stranded running job $name (age ${age}s >= ${stale_secs}s, no living worker)" >&2
    printf 'stranded in inbox/running for %ss with no living worker (recovered at startup)\n' "$age" >"$root/inbox/failed/$name.error"
    mv -f "$running" "$root/inbox/failed/$name"
    [[ ! -f $root/inbox/running/$stem.log ]] || mv -f "$root/inbox/running/$stem.log" "$root/inbox/failed/$stem.log"
  done
}

# import_pcap JOB SHA: index export/JOB.host.pcap in Arkime, tagged sandbox-SHA.
# #5002: capture is the swarm service elk_arkime-capture, so its running task's
# container is looked up. Its start command
# exports the credentials from the secret files, which a `docker exec` does not
# inherit, so they are read again here, inside the container. stderr is kept:
# a silenced failure hid the stopped container.
import_pcap() {
  local container
  # Installed next to this script by install-worker.sh.
  # shellcheck source=scripts/lib/task-container.sh
  . "$libexec/task-container.sh" || return 1
  container=$(task_container elk_arkime-capture hp-arkime-capture) || return 1
  # shellcheck disable=SC2016  # expands in the container
  docker exec "$container" sh -c '
    if [ -r /run/secrets/arkime_es_basic_auth ]; then
      ARKIME__elasticsearchBasicAuth=$(cat /run/secrets/arkime_es_basic_auth)
      export ARKIME__elasticsearchBasicAuth
    fi
    if [ -r /run/secrets/arkime_password_secret ]; then
      ARKIME__passwordSecret=$(cat /run/secrets/arkime_password_secret)
      export ARKIME__passwordSecret
    fi
    exec /opt/arkime/bin/capture -c /opt/arkime/etc/config.ini \
      -r "/opt/arkime/sandbox-import/$1.host.pcap" --copy \
      -n honeypot-sandbox --host honeypot-sandbox -t "sandbox-$2"
  ' sh "$1" "$2" >/dev/null
}

# APIARY#4582: a job is <sha>.json (a capture queued without options) or
# <sha>-<run tag>.json (one workbench run, which carries its options). Several
# runs of one sample can be queued at once; they share inbox/samples/<sha>, so
# the sample is removed only once no queued or running job still needs it.
sample_still_needed() {
  local sha=$1 job
  for job in "$root/inbox/queued/$sha.json" "$root/inbox/queued/$sha"-*.json \
    "$root/inbox/running/$sha.json" "$root/inbox/running/$sha"-*.json; do
    [[ -e $job ]] && return 0
  done
  return 1
}
sweep_stranded_running
"$status_export" --worker-state running
finish_status() {
  code=$?
  if ((code == 0)); then
    "$status_export" --worker-state idle
  else
    "$status_export" --worker-state error
  fi
}
trap finish_status EXIT

# #4641: one real-network run at a time across the Linux and Windows routes
# (netgw.py: one egress gateway). A real-network job whose gateway the other
# route holds stays in inbox/queued, where the backend reads it as waiting,
# instead of failing at once. The worker waits in-process, polling, because the
# path unit (PathExistsGlob on inbox/queued) would restart a worker that exited
# at once; after WORKER_EGRESS_PASS_SECS it exits and the path unit starts the
# next pass, inside TimeoutStartSec. A job older than WORKER_EGRESS_WAIT_SECS
# (the backend's 6 h queue cap, #4621) is no longer held back and fails as before.
netgw_py=$libexec/netgw.py
[[ -f $netgw_py ]] || netgw_py=$libexec/netgw/netgw.py
egress_wait_secs=${WORKER_EGRESS_WAIT_SECS:-21600}
egress_pass_secs=${WORKER_EGRESS_PASS_SECS:-900}
egress_poll_secs=${WORKER_EGRESS_POLL_SECS:-15}
pass_started=$(date +%s)
declare -A egress_announced=()
egress_holder_for() {
  local job=$1 mode mtime
  mode=$(jq -r '.run_options.network_mode // "isolated"' "$job" 2>/dev/null) || return 1
  case $mode in tor | guarded | proxy) ;; *) return 1 ;; esac
  mtime=$(stat -c %Y "$job" 2>/dev/null) || return 1
  (($(date +%s) - mtime < egress_wait_secs)) || return 1
  [[ -f $netgw_py ]] || return 1
  python3 -I "$netgw_py" egress-holder linux 2>/dev/null
}

shopt -s nullglob
while true; do
  queued_jobs=("$root/inbox/queued"/*.json)
  ((${#queued_jobs[@]})) || break
  started=0
  for queued in "${queued_jobs[@]}"; do
    name=$(basename "$queued")
    holder=$(egress_holder_for "$queued") || holder=""
    if [[ -n $holder ]]; then
      if [[ -z ${egress_announced[$name]:-} ]]; then
        echo "leaving $name queued: the egress gateway is in use by the $holder sandbox (one real-network run at a time)" >&2
        egress_announced[$name]=1
      fi
      continue
    fi
    started=1
    running="$root/inbox/running/$name"
    mv "$queued" "$running"
    # jq exits non-zero on unparseable JSON (e.g. a truncated write from a
    # disk-full condition); guarded so that falls through to the existing
    # invalid-request handling below instead of crashing the whole worker
    # via set -e before this job (or any other job still queued this batch)
    # gets routed through the normal .error/failed handling.
    sha=$(jq -r '.sha256 // empty' "$running" 2>/dev/null) || sha=""
    stem=${name%.json}
    if [[ ! $sha =~ ^[0-9a-f]{64}$ || ! ($stem == "$sha" || $stem =~ ^$sha-[A-Za-z0-9_]{1,80}$) || ! -f $root/inbox/samples/$sha ]]; then
      printf 'invalid request\n' >"$root/inbox/failed/$name.error"
      mv "$running" "$root/inbox/failed/$name"
      continue
    fi
    log="$root/inbox/running/$stem.log"
    # #4102: run options, when the job has them. Named without a .json suffix so
    # the stranded-job sweep above never reads it as a job.
    run_options_file="$root/inbox/running/$stem.run-options"
    run_args=()
    if jq -e '(.run_options | type) == "object"' "$running" >/dev/null 2>&1; then
      jq -c '{options: .run_options, capture_name: (.capture_name // ""), source: (.source // "")}' "$running" >"$run_options_file"
      run_args=(--run-options "$run_options_file")
    fi
    if "$libexec/run-linux-sample.sh" \
      --i-understand-this-executes-untrusted-code "$root/inbox/samples/$sha" "${run_args[@]}" | tee "$log"; then
      result=$(sed -n 's/^RESULT_DIR=//p' "$log" | tail -n 1)
      if [[ $result == "$root/results/"* && -f $result/report.json ]]; then
        export_tmp="$root/export/$(basename "$result").json.new"
        if "$libexec/export-result.py" \
          --request "$running" --result "$result" --output "$export_tmp"; then
          job=$(basename "$result")
          # #4568: the run's replay (its feed and connection streams) beside the
          # export, as the Windows runner records its own; best effort, and its
          # facts go into the export as `replay`.
          if [[ -f $libexec/live/linux_replay.py ]]; then
            replay=$(python3 -I "$libexec/live/linux_replay.py" record --result "$result" --export "$export_tmp" \
              --out-dir "$root/export" --job "$job" 2>"$result/replay.log") || true
            for artifact in "$root/export/$job.feed.jsonl" "$root/export/$job".stream-*.jsonl; do
              [[ -f $artifact && ! -L $artifact ]] || continue
              chown root:xore "$artifact" 2>/dev/null || true
              chmod 0640 "$artifact"
              # Created inside the export dir, they inherit its default ACL
              # (group r-x): set the group entry too, so the mask stays r.
              setfacl -m g::r,u:65534:r "$artifact" 2>/dev/null || true
            done
            if jq -e 'type == "object"' >/dev/null 2>&1 <<<"$replay"; then
              jq --argjson replay "$replay" '.replay = $replay' "$export_tmp" >"$export_tmp.replay" &&
                mv "$export_tmp.replay" "$export_tmp"
            fi
          fi
          mv "$export_tmp" "${export_tmp%.new}"
          bundle_tmp="${export_tmp%.json.new}.diagnostics.zip.new"
          [[ ! -f $bundle_tmp ]] || mv "$bundle_tmp" "${bundle_tmp%.new}"
          for capture in network.pcap guest-network.pcap; do
            [[ -f $result/$capture && ! -L $result/$capture ]] || continue
            size=$(stat -c %s "$result/$capture")
            ((size <= 67108864)) || continue
            suffix=host
            [[ $capture == guest-network.pcap ]] && suffix=guest
            install -m 0640 -o root -g xore "$result/$capture" "$root/export/$job.$suffix.pcap"
            # install -m replaces any ACL with the mode bits, so the default
            # ACL never reaches the copy; grant the backend (uid 65534) again.
            setfacl -m u:65534:r "$root/export/$job.$suffix.pcap" 2>/dev/null || true
          done
          # #4102 phase 3: the TLS key log of a run that intercepted HTTPS (mitm
          # mode, or guarded with interception). Only this run's own keys; the
          # downloads endpoint serves it next to the PCAPs so the capture can be
          # decrypted offline.
          keys="$result/netgw/mitm/sslkeys.log"
          if [[ -s $keys && ! -L $keys ]] && (($(stat -c %s "$keys") <= 16777216)); then
            install -m 0640 -o root -g xore "$keys" "$root/export/$job.sslkeys.log"
            setfacl -m u:65534:r "$root/export/$job.sslkeys.log" 2>/dev/null || true
          fi
          # #4220: the run's screen recording (live video) and its sidecar, which
          # carries the expiry the recordings purge timer acts on.
          if [[ -f $result/screen.webm && ! -L $result/screen.webm ]] && (($(stat -c %s "$result/screen.webm") <= 268435456)); then
            install -m 0640 -o root -g xore "$result/screen.webm" "$root/export/$job.screen.webm"
            setfacl -m u:65534:r "$root/export/$job.screen.webm" 2>/dev/null || true
            if [[ -f $result/screen.meta && ! -L $result/screen.meta ]]; then
              install -m 0640 -o root -g xore "$result/screen.meta" "$root/export/$job.screen.meta"
              setfacl -m u:65534:r "$root/export/$job.screen.meta" 2>/dev/null || true
            fi
          fi
          # #87: index the host-side capture into Arkime, tagged with the
          # sample's own hash so a result page and an Arkime session view
          # can be reached from each other. Not guest-network.pcap -- it's
          # loopback/resolver traffic from inside the guest, not the
          # externally-observable evidence Arkime's session view is for
          # (indexing both would double storage for marginal gain, per the
          # issue's own framing). One-shot `docker exec` against the
          # already-running monitor-mode container, not part of its own
          # long-running `command:` -- this container already has
          # /opt/arkime/sandbox-import mounted read-only over the same
          # export/ directory this loop just wrote into.
          # Best-effort: Arkime/ES being down must not fail an otherwise-
          # complete detonation over a search-indexing nicety: the pcap
          # itself is still downloadable from the result page either way.
          if [[ -f $root/export/$job.host.pcap ]]; then
            # #498: --wait-for-db is not a real arkime-capture option (6.6.0's
            # own --help has no such flag, ES connection info comes from
            # config.ini and the environment, not a CLI arg) -- confirmed live
            # that this made every single import fail outright with "option
            # parsing failed", never reaching Elasticsearch at all.
            if import_pcap "$job" "$sha"; then
              echo "Arkime import done for $job (sandbox-$sha)"
            else
              echo "Arkime import failed for $job (continuing)" >&2
            fi
          fi
          mv "$running" "$root/inbox/completed/$name"
          rm -f "$log" "$run_options_file"
          sample_still_needed "$sha" || rm -f "$root/inbox/samples/$sha"
          "$status_export" --worker-state running
          continue
        fi
      fi
      printf 'result export failed at %s\n' "$(date -u +%FT%TZ)" >"$root/inbox/failed/$name.error"
      mv "$running" "$root/inbox/failed/$name"
      mv "$log" "$root/inbox/failed/$stem.log" 2>/dev/null || true
      rm -f "$run_options_file"
      "$status_export" --worker-state running
    else
      printf 'analysis failed at %s\n' "$(date -u +%FT%TZ)" >"$root/inbox/failed/$name.error"
      mv "$running" "$root/inbox/failed/$name"
      mv "$log" "$root/inbox/failed/$stem.log" 2>/dev/null || true
      rm -f "$run_options_file"
      "$status_export" --worker-state running
    fi
  done
  if ((! started)); then
    # Only jobs waiting for the egress gateway are left.
    (($(date +%s) - pass_started < egress_pass_secs)) || break
    sleep "$egress_poll_secs"
  fi
done
