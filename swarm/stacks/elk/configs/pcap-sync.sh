#!/bin/sh
# The elk_pcap-sync copier: finished Suricata recordings from /src (sshfs) into
# /dst (arkime-raw), which arkime-capture watches. Runs under busybox sh.
#
#   pcap-sync.sh          copy, one pass every 30 s, then clean up old recordings
#   pcap-sync.sh health   healthcheck: a recording on /src is fresh and the loop is alive
#
# A recording is a file whose name matches pcap-recording.ere, the rule the two
# watches use too. It is finished when a recording with a later time in its name
# exists and its size and time stamp were the same on the pass before.
#
# A copy appears under its final name only when it is complete: it is written
# as .part.<time> and renamed. arkime-capture --monitor notices a file that is
# closed after writing, not a rename, so the final name is then opened for
# appending and closed, nothing written. A .pending.<time> marker stays until
# that has happened. Neither helper name may contain "log.pcap.": Arkime would
# import it.
src=${PCAP_SYNC_SRC:-/src}
dst=${PCAP_SYNC_DST:-/dst}
work=${PCAP_SYNC_TMP:-/tmp}
rule=${PCAP_SYNC_RULE:-/etc/pcap-sync/pcap-recording.ere}
heartbeat=$work/.pcap-sync-heartbeat

# An empty rule file would match every name.
if [ ! -s "$rule" ]; then
  echo "pcap-sync: no rule file $rule" >&2
  exit 1
fi

# The recordings in folder $1, oldest first by the time in the name
# (seconds, then microseconds). Status 1: the folder cannot be read.
recordings() {
  all=$(ls -1 "$1" 2>/dev/null) || return 1
  printf '%s\n' "$all" | grep -E -f "$rule" | sort -t . -k 3,3n -k 4,4n
}

health() {
  list=$(recordings "$src") || return 1
  newest=$(printf '%s\n' "$list" | tail -n 1)
  [ -n "$newest" ] || return 1
  mtime=$(stat -c %Y "$src/$newest" 2>/dev/null) || return 1
  now=$(date +%s)
  [ $((now - mtime)) -lt 900 ] || return 1
  beaten=$(stat -c %Y "$heartbeat" 2>/dev/null) || return 1
  [ $((now - beaten)) -lt 180 ]
}

if [ "${1:-}" = health ]; then
  health
  exit
fi

# #5272: the heartbeat stands still while a copy fails, so a folder this user
# cannot write turns the service unhealthy.
beat() { [ "$before$failed" != 00 ] || touch "$heartbeat"; }

# Tells arkime-capture about the renamed recording $1 (see the top comment).
# "true", not ":": a failed redirection on a special builtin ends the shell.
announce() {
  if true 2>/dev/null >>"$dst/$1"; then
    rm -f "$dst/.pending.${1#log.pcap.}"
  else
    echo "pcap-sync: cannot announce $1" >&2
    failed=1
  fi
}

copy() { # copy the recording $1, once it is finished
  n=$1
  id=${n#log.pcap.}
  stage=$work/sync.$id
  seen=$work/seen.$id
  part=$dst/.part.$id

  # Finished: unchanged since the pass before.
  sig=$(stat -c '%s %Y' "$src/$n" 2>/dev/null) || return 0
  if [ "$(cat "$seen" 2>/dev/null)" != "$sig" ]; then
    echo "$sig" >"$seen"
    rm -f "$stage"
    return 0
  fi
  size=${sig% *}

  # #2584: a plain single-shot `cp` of a large recording from /src
  # (sshfs-backed on the host) can run for minutes and monopolise the channel
  # the healthcheck reads over, so the container gets killed mid-copy. Stage it
  # in the container's own /tmp in short timeout-bounded dd chunks that resume
  # across passes by size.
  [ -e "$stage" ] || true >"$stage"
  have=$(stat -c %s "$stage" 2>/dev/null || echo 0)
  if [ "$have" -lt "$size" ]; then
    timeout 8 dd if="$src/$n" of="$stage" bs=1M \
      skip=$((have / 1048576)) seek=$((have / 1048576)) \
      conv=notrunc 2>/dev/null
    have=$(stat -c %s "$stage" 2>/dev/null || echo 0)
  fi
  [ "$have" -ge "$size" ] || return 0

  # Compare with the source, closed by now, before the final name exists.
  if ! cp -p "$stage" "$part" || [ "$(stat -c %s "$part" 2>/dev/null)" != "$size" ]; then
    echo "pcap-sync: copy of $n broke off" >&2
    failed=1
  elif [ "$(stat -c '%s %Y' "$src/$n" 2>/dev/null)" != "$sig" ]; then
    echo "pcap-sync: $n changed while it was copied, taken again later" >&2
    rm -f "$seen"
  else
    touch -r "$src/$n" "$part" 2>/dev/null
    if true 2>/dev/null >"$dst/.pending.$id" && mv "$part" "$dst/$n"; then
      rm -f "$seen"
      announce "$n"
    else
      echo "pcap-sync: cannot publish $n" >&2
      failed=1
    fi
  fi
  rm -f "$stage" "$part"
}

pass() {
  # Left over from a pass that broke off; there is only one copier.
  rm -f "$dst"/.part.*
  # Renamed but not announced, e.g. the container stopped in between. Closing an
  # imported, unchanged recording once more did not import it again on v6.9.3
  # with --skip (at once, later and after a restart of capture).
  for m in "$dst"/.pending.*; do
    [ -e "$m" ] || continue
    n=log.pcap.${m##*/.pending.}
    if [ -e "$dst/$n" ]; then announce "$n"; else rm -f "$m"; fi
  done
  if ! list=$(recordings "$src"); then
    echo "pcap-sync: $src cannot be read" >&2
    failed=1
    return
  fi
  newest=$(printf '%s\n' "$list" | tail -n 1)
  # The rule admits no blanks, so the names split cleanly.
  for f in $list; do
    # #3170: per file, not per pass: a long pass must never read as wedged.
    beat
    [ "$f" = "$newest" ] && continue
    [ -e "$dst/$f" ] && continue
    copy "$f"
  done
}

# #3170: seed before the loop so a cold start against a large backlog never
# reads as dead before the first pass can finish.
touch "$heartbeat"
failed=0
while true; do
  before=$failed
  failed=0
  pass
  # Retention: an age ceiling, then a size ceiling that actually binds.
  # #1737 -- what looked like a 14-day policy was really "the store has only
  # existed for 14 days": at ~13 GB/day the old -mtime +50 rule would not have
  # deleted anything until the store reached roughly 650 GB. Age first, because
  # it is what an operator reasons about. Size second, because it is what the
  # disk enforces: a traffic spike is exactly when a day-based rule overruns.
  find "$dst" -type f -name 'log.pcap.*' -mtime "+${PCAP_RETENTION_DAYS:-14}" -delete
  # Oldest-first until under the cap. du -k for busybox portability; one file
  # per round so it can never overshoot.
  cap_kb=$((${PCAP_MAX_GB:-200} * 1024 * 1024))
  while [ "$(du -sk "$dst" 2>/dev/null | cut -f1)" -gt "$cap_kb" ]; do
    oldest=$(ls -tr "$dst" 2>/dev/null | head -1)
    [ -n "$oldest" ] || break
    rm -f "$dst/$oldest" || break
  done
  # #3170: proves this loop completed a pass, not just that /src is fresh.
  [ "$failed" -ne 0 ] || touch "$heartbeat"
  sleep 30
done
