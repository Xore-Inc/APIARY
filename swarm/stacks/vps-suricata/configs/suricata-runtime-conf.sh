#!/bin/sh
# #4921: write HOME_NET, EXTERNAL_NET and threshold-file INTO the suricata.yaml
# Suricata runs with, instead of passing them as `--set` arguments.
#
# A live rule reload (`suricatasc -c reload-rules` or SIGUSR2, done by the
# rules refresh every 6 h since #4339) builds the new detection engine from a
# fresh read of the `-c` file. Command-line `--set` overrides are not part of
# that read. With HOME_NET as `--set`, the first reload put the yaml
# placeholder (192.168.0.0/16) back, so every `-> $HOME_NET` rule (all local
# 920xxxxx rules and most ET rules) stopped matching traffic to the VPS
# address, and the threshold/suppress file went back to the image's empty
# default. Seen live: local alerts only in the ~15 min between an engine start
# and the first reload; 0 HONEYPOT-WEB alerts after 2026-12-04.
#
# usage: suricata-runtime-conf.sh SRC DST HOME_NET EXTERNAL_NET THRESHOLD_FILE [CMD ARG...]
#   Renders SRC to DST with the three values, checks each one landed, then
#   execs CMD (normally the image entrypoint with `-c DST`) when given.
set -eu

if [ "$#" -lt 5 ]; then
  echo "usage: $0 SRC DST HOME_NET EXTERNAL_NET THRESHOLD_FILE [CMD ARG...]" >&2
  exit 2
fi
src=$1
dst=$2
home_net=$3
external_net=$4
threshold=$5
shift 5

for value in "$home_net" "$external_net" "$threshold"; do
  case "$value" in
    "" | *'|'* | *'&'* | *'\'* | *'"'* | *"
"*)
      echo "suricata-runtime-conf: refusing an empty value or one with | & \\ \" or a newline" >&2
      exit 1
      ;;
  esac
done

sed \
  -e "s|^\\(    HOME_NET:\\).*|\\1 \"$home_net\"|" \
  -e "s|^\\(    EXTERNAL_NET:\\).*|\\1 \"$external_net\"|" \
  -e "s|^threshold-file:.*|threshold-file: $threshold|" \
  "$src" >"$dst.tmp"

# A changed layout of SRC must fail the start, not silently keep the placeholder.
for line in "    HOME_NET: \"$home_net\"" "    EXTERNAL_NET: \"$external_net\"" "threshold-file: $threshold"; do
  if ! grep -qxF "$line" "$dst.tmp"; then
    rm -f "$dst.tmp"
    echo "suricata-runtime-conf: $src has no line to render for: ${line%%:*}" >&2
    exit 1
  fi
done
chmod 0644 "$dst.tmp"
mv "$dst.tmp" "$dst"

if [ "$#" -gt 0 ]; then
  exec "$@"
fi
