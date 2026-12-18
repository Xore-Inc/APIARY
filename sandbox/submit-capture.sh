#!/usr/bin/env bash
set -euo pipefail

[[ ${EUID} -eq 0 ]] || {
  echo "Run as root" >&2; exit 1
}
hash=${1:-}
hash=${hash,,}
[[ $hash =~ ^[0-9a-f]{32,64}$ ]] || {
  echo "Usage: $0 <captured MD5/SHA-1/SHA-256 filename or SHA-256> [run-options.json]" >&2; exit 2
}
# #4102: an explicit run with options is a new detonation, so the analysed-
# already skip below does not apply to it. The options object is checked again
# here; the dashboard's validation is the first gate, this is the host's.
options_file=${2:-}
run_options=
if [[ -n $options_file ]]; then
  [[ -f $options_file && ! -L $options_file ]] || {
    echo "run options file is not a regular file" >&2; exit 2
  }
  jq -e 'type == "object"' "$options_file" >/dev/null || {
    echo "run options are not a JSON object" >&2; exit 2
  }
  run_options=$(jq -c . "$options_file")
fi
# APIARY#4582: every run with options is its own job, <sha>-<run tag>.json, so
# runs of one sample queued together each execute; before, a second run found
# <sha>.json already queued and was dropped as "already queued". The tag is the
# workbench run id the request carries, else one made for this request.
job_tag=
if [[ -n $run_options ]]; then
  job_tag=$(jq -r '.run_id // "" | strings' <<<"$run_options")
  [[ $job_tag =~ ^[A-Za-z0-9_]{1,80}$ ]] || job_tag="cli_$(date -u +%Y%m%dT%H%M%S)_$$"
fi

root_dir=/var/lib/honeypot-sandbox
queue="$root_dir/inbox/queued"
samples="$root_dir/inbox/samples"
mkdir -p "$queue" "$samples" "$root_dir/inbox/completed" "$root_dir/inbox/failed" "$root_dir/export"
chmod 0700 "$root_dir/inbox" "$queue" "$samples" "$root_dir/inbox/completed" "$root_dir/inbox/failed"
# The dashboard backend and the ES importer read export/ as uid 65534 (#4024,
# #4041). chmod recomputes an ACL mask from the group bits, so the grant is
# reasserted after every mode change.
chmod 0750 "$root_dir/export"
setfacl -m u:65534:rx,d:u:65534:rx,mask::rx "$root_dir/export" 2>/dev/null || true

roots=(/opt/stacks/apiary/logs/cowrie/downloads)
labels=(cowrie)
dionaea_root="$(docker volume inspect dionaea-lib --format '{{.Mountpoint}}' 2>/dev/null || true)/binaries"
scripts_root="$(docker volume inspect dashboard-state --format '{{.Mountpoint}}' 2>/dev/null || true)/script-payloads"
[[ $dionaea_root == /* && -d $dionaea_root ]] && {
  roots+=("$dionaea_root")
  labels+=(dionaea)
}
[[ $scripts_root == /* && -d $scripts_root ]] && {
  roots+=("$scripts_root")
  labels+=(scripts)
}
# #4222: operator-uploaded samples (the backend's /uploads/samples).
upload_root=${APIARY_UPLOAD_DIR:-/var/lib/apiary-uploads/samples}
[[ -d $upload_root ]] && {
  roots+=("$upload_root")
  labels+=(uploaded)
}

if [[ -z $job_tag && -e $queue/$hash.json ]]; then
  echo "Capture already queued: $hash"
  exit 0
fi

previous_request=
if [[ -z $options_file && ${#hash} -eq 64 && -f $root_dir/inbox/completed/$hash.json ]]; then
  previous_request=$root_dir/inbox/completed/$hash.json
  latest_export=
  shopt -s nullglob
  matching_exports=("$root_dir/export/"*-"${hash:0:12}".json)
  shopt -u nullglob
  if ((${#matching_exports[@]})); then
    latest_export=$(printf '%s\n' "${matching_exports[@]}" | sort | tail -n 1)
  fi
  if [[ -z $latest_export ]] ||
    [[ $(jq -r '.sha256 // empty' "$latest_export" 2>/dev/null) != "$hash" ]] ||
    [[ $(jq -r '.run_status // "completed"' "$latest_export" 2>/dev/null) != failed ]]; then
    echo "Capture already analyzed: $hash"
    exit 0
  fi
fi

candidate=
source_name=
if [[ -n $previous_request ]]; then
  previous_source=$(jq -r '.source // empty' "$previous_request")
  previous_name=$(jq -r '.capture_name // empty' "$previous_request")
  if [[ $previous_name != */* && -n $previous_name ]]; then
    for index in "${!roots[@]}"; do
      [[ ${labels[$index]} == "$previous_source" ]] || continue
      found=$(find "${roots[$index]}" -xdev -type f -name "$previous_name" -print -quit 2>/dev/null || true)
      if [[ -n $found ]]; then
        candidate=$found
        source_name=${labels[$index]}; break
      fi
    done
  fi
fi
for index in "${!roots[@]}"; do
  [[ -z $candidate ]] || break
  root=${roots[$index]}
  found=$(find "$root" -xdev -type f -name "$hash" -print -quit 2>/dev/null || true)
  if [[ -n $found ]]; then
    candidate=$found
    source_name=${labels[$index]}; break
  fi
done
if [[ -z $candidate && ${#hash} -eq 64 ]]; then
  for index in "${!roots[@]}"; do
    root=${roots[$index]}
    while IFS= read -r -d '' path; do
      [[ $(sha256sum "$path" | awk '{print $1}') == "$hash" ]] || continue
      candidate=$path
      source_name=${labels[$index]}; break 2
    done < <(find "$root" -xdev -type f -regextype posix-extended -regex '.*/[0-9a-fA-F]{32,64}' -print0 2>/dev/null)
  done
fi
[[ -n $candidate ]] || {
  echo "No captured payload resolves to $hash" >&2; exit 1
}

sha256=$(sha256sum "$candidate" | awk '{print $1}')
if [[ -z $job_tag && $sha256 != "$hash" ]] &&
  { [[ -e $root_dir/inbox/completed/$sha256.json ]] || [[ -e $queue/$sha256.json ]]; }; then
  echo "Capture already queued or analyzed: $sha256"
  exit 0
fi
job=$sha256
if [[ -n $job_tag ]]; then
  job=$sha256-$job_tag
  # The same run handed over twice (a retried request) is still one job.
  if [[ -e $queue/$job.json || -e $root_dir/inbox/running/$job.json ]]; then
    echo "Run already queued: $job"
    exit 0
  fi
fi
[[ -z $previous_request ]] || rm -f "$previous_request"
install -m 0400 -o root -g root "$candidate" "$samples/$sha256.new"
mv -f "$samples/$sha256.new" "$samples/$sha256"
request="$queue/$job.json"
jq -n --arg sha256 "$sha256" --arg requested_at "$(date -u +%FT%TZ)" \
  --arg source "$source_name" --arg capture_name "$(basename "$candidate")" \
  --argjson run_options "${run_options:-null}" \
  '{version:1,sha256:$sha256,requested_at:$requested_at,source:$source,capture_name:$capture_name} + (if $run_options == null then {} else {run_options:$run_options} end)' \
  >"$request.new"
mv -f "$request.new" "$request"
/usr/local/libexec/honeypot-sandbox/status-export.py --worker-state idle 2>/dev/null || true
systemctl start --no-block honeypot-sandbox-worker.service
echo "Queued isolated Linux analysis: $job"
