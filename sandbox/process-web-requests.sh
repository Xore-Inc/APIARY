#!/usr/bin/env bash
set -euo pipefail

root=/var/lib/honeypot-sandbox/requests
pending="$root/pending"
rejected="$root/rejected"
# #4172: a worker started by CI (CI=true) never works on a live path.
if [[ ${CI:-} == true && ${APIARY_ALLOW_LIVE_PATHS:-} != 1 ]]; then
  live='^((/opt/stacks/apiary|/var/dockge|/mnt/usb-recovery|/etc/apiary|/var/lib/apiary|/var/lib/apiary-uploads)(/|$)|/var/lib/honeypot|/etc/honeypot|/run/honeypot|/run/lock/honeypot|/(ghidra|cape|windows-sandbox)-(requests|results))'
  for path in "$root"; do
    if [[ $path =~ $live ]]; then
      echo "refusing live path under CI=true (#4172): $path" >&2
      exit 78
    fi
  done
fi

install -d -m 0700 -o root -g root "$pending" "$rejected"
# apiary-backend's backend-service-mounted (image USER nobody, uid 65534)
# is what CREATES the *.request files here -- install -d resets the base
# mode on every run, which collapses any ACL mask back down too (Linux:
# chmod on a dir with an ACL recomputes the mask from the requested group
# bits), silently reverting the grant below on this script's very next
# invocation if it isn't reasserted every time alongside it.
setfacl -m u:65534:rwx,mask::rwx "$pending" 2>/dev/null || true

exec 9>/run/lock/honeypot-sandbox-web-requests.lock
flock -n 9 || exit 0
shopt -s nullglob
while true; do
  requests=("$pending"/*.request)
  ((${#requests[@]})) || break
  for request in "${requests[@]}"; do
    name=$(basename "$request")
    hash=${name%.request}
    if [[ ! $hash =~ ^[0-9a-f]{32,64}$ ]]; then
      mv -f "$request" "$rejected/$name"
      printf 'invalid hash request at %s\n' "$(date -u +%FT%TZ)" >"$rejected/$name.error"
      continue
    fi
    # #4102: a request body carries the run options. Accept only the version-1
    # Linux shape for this hash, then hand the options object to the submit step.
    options_file=
    if [[ -s $request ]]; then
      if ! jq -e --arg hash "$hash" \
        '.version == 1 and .sha256 == $hash and .route == "linux-sandbox" and (.options | type == "object")' \
        "$request" >/dev/null 2>&1; then
        mv -f "$request" "$rejected/$name"
        printf 'invalid run options at %s\n' "$(date -u +%FT%TZ)" >"$rejected/$name.error"
        logger -t honeypot-sandbox "rejected web request $hash: invalid run options"
        continue
      fi
      options_file=$(mktemp -p /run honeypot-sandbox-options.XXXXXX)
      # #4220: the run id (the live view's token names it) and the recording's
      # expiry ride along inside the options; run-linux-sample.sh checks both.
      # #4223: the tools collection rides along the same way.
      jq -c '.options + {run_id: (.run_id // ""), recording_expires_at: (.recording_expires_at // ""), tools: (.tools // [])}' "$request" >"$options_file"
    fi
    # #4221/#4182: a URL run (the desktop's browser opens it). Its "sample" is
    # the normalized URL itself (the backend's key is its SHA-256), queued here
    # directly: there is no capture to resolve.
    if [[ -n $options_file ]] && [[ $(jq -r '.target.kind // "file"' "$request") == url ]]; then
      url=$(jq -r '.target.url // ""' "$request")
      if [[ ! $url =~ ^https?://[^[:space:][:cntrl:]]{1,2040}$ || $(printf '%s' "$url" | sha256sum | awk '{print $1}') != "$hash" ]]; then
        mv -f "$request" "$rejected/$name"
        printf 'URL does not match its key at %s\n' "$(date -u +%FT%TZ)" >"$rejected/$name.error"
        rm -f "$options_file"
        continue
      fi
      inbox=/var/lib/honeypot-sandbox/inbox
      install -d -m 0700 "$inbox/queued" "$inbox/samples"
      # APIARY#4582: one job per run (<key>-<run id>.json, as submit-capture.sh
      # names them), so two runs of one URL both execute.
      job_tag=$(jq -r '.run_id // "" | strings' "$request")
      [[ $job_tag =~ ^[A-Za-z0-9_]{1,80}$ ]] || job_tag="url_$(date -u +%Y%m%dT%H%M%S)_$$"
      job=$hash-$job_tag
      if [[ -e $inbox/queued/$job.json || -e $inbox/running/$job.json ]]; then
        rm -f "$request" "$options_file"
        logger -t honeypot-sandbox "web request $hash: run already queued ($job)"
        continue
      fi
      printf '%s' "$url" >"$inbox/samples/$hash.new"
      chmod 0400 "$inbox/samples/$hash.new"
      mv -f "$inbox/samples/$hash.new" "$inbox/samples/$hash"
      jq -n --arg sha256 "$hash" --arg requested_at "$(date -u +%FT%TZ)" --slurpfile o "$options_file" --slurpfile r "$request" \
        '{version:1, sha256:$sha256, requested_at:$requested_at, source:"url", capture_name:"",
          run_options: ($o[0] + {target: $r[0].target})}' >"$inbox/queued/$job.json.new"
      mv -f "$inbox/queued/$job.json.new" "$inbox/queued/$job.json"
      rm -f "$request" "$options_file"
      logger -t honeypot-sandbox "web request $hash: queued URL run"
      continue
    fi
    if output=$(/usr/local/sbin/honeypot-sandbox-submit "$hash" ${options_file:+"$options_file"} 2>&1); then
      rm -f "$request"
      [[ -z $options_file ]] || rm -f "$options_file"
      logger -t honeypot-sandbox "web request $hash: $output"
    else
      mv -f "$request" "$rejected/$name"
      printf '%s\n' "$output" >"$rejected/$name.error"
      [[ -z $options_file ]] || rm -f "$options_file"
      logger -t honeypot-sandbox "rejected web request $hash: $output"
    fi
  done
done

# A burst can enqueue additional jobs while the path-triggered worker is already
# active. Starting it after the handoff closes that systemd path-unit race.
systemctl start --no-block honeypot-sandbox-worker.service
