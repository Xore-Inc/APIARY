#!/usr/bin/env bash
# honeypot-sandbox-purge (APIARY #4102): removes one Linux sandbox job's files
# when the backend's retention sweep asks for it.
#
# The backend writes <job>.purge into the sandbox request spool, and only for a
# job it has recorded. This watcher checks the marker again and deletes nothing
# else: the job's export files (<job>.json, .diagnostics.zip, .host.pcap,
# .guest.pcap, .sslkeys.log, the screen recording .screen.webm and .screen.meta)
# and its own results directory. Each path must resolve inside its
# root, and symlinks are refused. Every decision is logged to the journal.
set -euo pipefail

pending=/var/lib/honeypot-sandbox/requests/pending
rejected=/var/lib/honeypot-sandbox/requests/rejected
export_dir=/var/lib/honeypot-sandbox/export
results_dir=/var/lib/honeypot-sandbox/results
exec 9>/run/lock/honeypot-sandbox-purge.lock
flock -n 9 || exit 0
install -d -m 0700 -o root -g root "$rejected"

shopt -s nullglob
for marker in "$pending"/*.purge; do
  name=$(basename -- "$marker")
  job=${name%.purge}
  reject() {
    logger -t honeypot-sandbox "purge refused for $name: $1"
    mv -f -- "$marker" "$rejected/$name"
    printf '%s\n' "$1" >"$rejected/$name.error"
  }
  if [[ ! $job =~ ^linux-[0-9]{8}T[0-9]{6}Z-[0-9a-f]{12}$ ]]; then
    reject "not a Linux sandbox job id"
    continue
  fi
  if [[ -L $marker ]] || ! jq -e --arg job "$job" \
      '.version == 1 and .kind == "purge-run-artifacts" and .job == $job' "$marker" >/dev/null 2>&1; then
    reject "marker body does not match its name"
    continue
  fi

  removed=0
  for suffix in .json .diagnostics.zip .host.pcap .guest.pcap .sslkeys.log .screen.webm .screen.meta; do
    file="$export_dir/$job$suffix"
    [[ -e $file || -L $file ]] || continue
    if [[ -L $file ]]; then
      logger -t honeypot-sandbox "purge: refused symlink $file"
      continue
    fi
    [[ $(readlink -f -- "$file") == "$file" ]] || { logger -t honeypot-sandbox "purge: $file escapes its root; kept"; continue; }
    rm -f -- "$file"
    removed=$((removed + 1))
  done

  run_dir="$results_dir/$job"
  if [[ -d $run_dir && ! -L $run_dir && $(readlink -f -- "$run_dir") == "$run_dir" ]]; then
    rm -rf -- "$run_dir"
    removed=$((removed + 1))
  fi

  logger -t honeypot-sandbox "purged job $job: $removed item(s)"
  rm -f -- "$marker"
done
