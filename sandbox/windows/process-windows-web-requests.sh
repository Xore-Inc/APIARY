#!/usr/bin/env bash
# Validate dashboard markers without executing samples. A ready marker stays
# in pending/ for run_pending.sh. A rejected one leaves the runnable spool.
set -euo pipefail

request_dir=${WINDOWS_SANDBOX_REQUEST_DIR:-/var/lib/honeypot-windows-sandbox/requests/pending}
rejected_dir="$(dirname "$request_dir")/rejected"
samples_dir=${WINDOWS_SANDBOX_SAMPLES_DIR:-/var/lib/honeypot-sandbox/inbox/samples}

# #4172: a worker started by CI (CI=true) never works on a live path.
if [[ ${CI:-} == true && ${APIARY_ALLOW_LIVE_PATHS:-} != 1 ]]; then
  live='^((/opt/stacks/apiary|/var/dockge|/mnt/usb-recovery|/etc/apiary|/var/lib/apiary|/var/lib/apiary-uploads)(/|$)|/var/lib/honeypot|/etc/honeypot|/run/honeypot|/run/lock/honeypot|/(ghidra|cape|windows-sandbox)-(requests|results))'
  for path in "$request_dir" "$samples_dir"; do
    if [[ $path =~ $live ]]; then
      echo "refusing live path under CI=true (#4172): $path" >&2
      exit 78
    fi
  done
fi

# The unit runs this mode in a separate timeout process group. Only the
# parent publishes the staged file, so a late copy cannot revive a rejection.
stage() {
  local hash=$1 staged=$2 marker="$request_dir/$1.request"
  local mount volume suffix root candidate digest unavailable=0
  local roots=("${WINDOWS_SANDBOX_COWRIE_DIR:-/opt/stacks/apiary/logs/cowrie/downloads}")
  local uploads=${APIARY_UPLOAD_DIR:-/var/lib/apiary-uploads/samples}
  if [[ -s $marker ]] && jq -e '.target.kind == "url"' "$marker" >/dev/null 2>&1; then
    python3 -I "${WINDOWS_SANDBOX_WINSBX:-/usr/local/libexec/honeypot-sandbox/windows/orchestrate/winsbx.py}" \
      url-launcher --marker "$marker" --out "$staged"
    return
  fi
  [[ ! -f $samples_dir/$hash ]] || return 0
  [[ ! -d $uploads ]] || roots+=("$uploads")
  # #4612: a name miss must never trigger a content scan of the store.
  # Try local roots before asking Docker, so a stalled volume lookup
  # cannot block an upload. MD5-only captures need a shared inbox entry.
  for root in "${roots[@]}" dionaea-lib dashboard-state; do
    if [[ $root == dionaea-lib || $root == dashboard-state ]]; then
      volume=$root
      if ! mount=$(docker volume inspect "$volume" --format '{{.Mountpoint}}') || [[ $mount != /* ]]; then
        unavailable=1
        continue
      fi
      suffix=binaries
      [[ $volume != dashboard-state ]] || suffix=script-payloads
      root="$mount/$suffix"
    fi
    if ! candidate=$(find "$root" -xdev -type f -name "$hash" -print -quit); then
      unavailable=1
      continue
    fi
    [[ -n $candidate ]] || continue
    install -m 0400 -o root -g root "$candidate" "$staged"
    digest=$(sha256sum <"$staged")
    [[ ${digest%% *} == "$hash" ]] || return 65
    return 0
  done
  ((unavailable == 0)) || return 75
  return 66
}

case ${1:-} in
  --stage)
    stage "$2" "$3"; exit 0
    ;;
  --record-result)
    # ExecStopPost runs even when systemd kills a hung validator. Keep a
    # timestamp across successful retries so the notifier can see the failure.
    if [[ ${SERVICE_RESULT:-success} != success ]]; then
      touch "${WINDOWS_SANDBOX_RESULTS_DIR:-/var/lib/honeypot-windows-sandbox/export}/.web-requests-failed"
    fi
    exit 0
    ;;
esac

shopt -s nullglob
requests=("$request_dir"/*.request)
((${#requests[@]})) || exit 0

install -d -m 0700 -o root -g root "$request_dir" "$rejected_dir" "$samples_dir"
# apiary-backend's backend-service-mounted (image USER nobody, uid 65534)
# is what CREATES the *.request files here -- install -d resets the base
# mode on every run, which collapses any ACL mask back down too (Linux:
# chmod on a dir with an ACL recomputes the mask from the requested group
# bits), silently reverting the grant below on this script's very next
# invocation if it isn't reasserted every time alongside it.
setfacl -m u:65534:rwx,mask::rwx "$request_dir" 2>/dev/null || true

exec 9>"${WINDOWS_SANDBOX_WEB_LOCK:-/run/lock/honeypot-windows-sandbox-web-requests.lock}"
# #4459: a second trigger that found the lock held used to exit 0 at once. The
# holder had already listed the spool, so a request written after that was never
# resolved, and the worker then dropped it as a missing sample. Wait for the
# holder instead (it needs only seconds, the unit allows 2 min); the waiter then
# lists the spool afresh and sees the new request.
if ! flock -w "${WEB_REQUESTS_LOCK_WAIT_SECS:-45}" 9; then
  echo "web-requests lock busy for ${WEB_REQUESTS_LOCK_WAIT_SECS:-45}s; the next trigger resolves the spool" >&2
  exit 0
fi

# Leave headroom for the lock wait and the last request under TimeoutStartSec.
# The timer revisits the rest even if no subsequent PathChanged event arrives.
SECONDS=0
ready=0
for request in "$request_dir"/*.request; do
  ((SECONDS < 55)) || break
  [[ -f $request && ! -L $request ]] || continue
  name=${request##*/}
  hash=${name%.request}
  suffix=invalid
  if [[ ! $hash =~ ^[0-9a-f]{64}$ ]]; then
    reason="invalid SHA-256 request"
  else
    staged="$samples_dir/$hash.new"
    rm -f -- "$staged"
    rm -f -- "$request.rejected"
    if timeout --kill-after=1s 8s bash "$0" --stage "$hash" "$staged"; then
      [[ ! -f $staged ]] || mv -fT -- "$staged" "$samples_dir/$hash"
      ready=1
      continue
    else
      status=$?
    fi
    rm -f -- "$staged"
    case $status in
      124 | 137)
        suffix=lookup-timeout
        reason="sample lookup exceeded 8 seconds"
        ;;
      66)
        suffix=missing-sample
        reason="no cached sample or capture named by this SHA-256"
        ;;
      65) reason="capture content does not match the requested SHA-256" ;;
      2) reason="invalid URL request" ;;
      *)
        suffix=store-unavailable
        reason="sample store unavailable, retry when storage recovers"
        ;;
    esac
  fi
  # Publish before removing the pending marker so reconciliation never sees
  # an empty gap and mistakes a rejection for a successful worker claim.
  if [[ $hash =~ ^[0-9a-f]{64}$ ]]; then
    terminal=$(mktemp "$rejected_dir/.terminal.XXXXXXXX")
    if head -c 65536 -- "$request" | jq -ce --arg code "$suffix" \
      'select(.run_id | type == "string" and length > 0) | {run_id, route, code: $code}' >"$terminal"; then
      chmod 0644 "$terminal"
      mv -fT -- "$terminal" "$request.rejected"
    else
      rm -f -- "$terminal"
    fi
  fi
  mv -fT -- "$request" "$rejected_dir/$name"
  note=$(mktemp "$rejected_dir/.reason.XXXXXXXX")
  printf '%s at %s\n' "$reason" "$(date -u +%FT%TZ)" >"$note"
  mv -fT -- "$note" "$rejected_dir/$name.error"
  logger -t honeypot-windows-sandbox -- "rejected $name: $reason"
done

if ((ready)); then
  systemctl start --no-block honeypot-windows-sandbox-worker.service
fi
