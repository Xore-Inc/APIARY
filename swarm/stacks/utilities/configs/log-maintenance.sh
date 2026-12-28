#!/bin/sh
set -eu

# Rotate human-readable sensor logs. JSON event streams are exempt from THIS
# copytruncate rotation so Filebeat inode/offset tracking and dashboard
# ingestion stay intact -- but as of #120 several of them now rotate
# themselves natively (cowrie's own CowrieDailyLogFile, and a self-rotating
# logger in multipot/http-honeypot's Go writers), the same way #79 gave
# Suricata's eve.json a rotate-interval instead of an external copytruncate.
# Those writers close/rename/reopen on their own; all that's left for this
# script to do is prune the renamed files once they age out, same as
# vps/suricata-log-maintenance.sh already does for eve-*.json.
max_bytes="${MAX_LOG_BYTES:-268435456}"
interval="${CHECK_INTERVAL:-300}"
rotations="${ROTATIONS:-4}"
start_delay="${START_DELAY:-60}"
# #261: default derives from the shared HONEYPOT_RETENTION_DAYS knob at the
# same 1/10 ratio this repo's previous independent default already used
# (4320min = 3d against a 30d default) -- deliberately far shorter than
# elasticsearch-setup.sh's ILM retention, since this is only raw on-disk
# JSON that needs to outlive Filebeat's ingest lag, not the searchable
# history ES/Kibana hold. JSON_RETENTION_MINUTES still overrides directly.
json_retention_min="${JSON_RETENTION_MINUTES:-$((${HONEYPOT_RETENTION_DAYS:-30} * 1440 / 10))}"

size_of() {
  stat -c %s "$1" 2>/dev/null || wc -c <"$1"
}

rotate() {
  file="$1"
  [ -f "$file" ] || return 0
  size="$(size_of "$file")"
  [ "$size" -ge "$max_bytes" ] || return 0

  i="$rotations"
  while [ "$i" -gt 1 ]; do
    prev=$((i - 1))
    [ -f "$file.$prev.gz" ] && mv -f "$file.$prev.gz" "$file.$i.gz"
    i="$prev"
  done

  # copytruncate avoids requiring the Docker socket merely to signal/restart
  # writers. The short copy/truncate window may duplicate a partial line, which
  # is acceptable for diagnostic text logs and never affects JSON event logs.
  cp -p "$file" "$file.1"
  : >"$file"
  gzip -f "$file.1"
  echo "log-maintenance: rotated $file ($size bytes)" >&2
}

# Give operators time to archive an unexpectedly large pre-existing log before
# the first maintenance pass after a deployment.
sleep "$start_delay"

while true; do
  rotate /logs/dionaea/dionaea.log
  rotate /logs/dionaea/dionaea-errors.log
  # #115: six conpot personas (conpot, conpot-s7-1200, conpot-s7-1500,
  # conpot-iec104, conpot-guardian, conpot-kamstrup) each write their own
  # /logs/conpot*/conpot.log, matching the compose file's own volume layout
  # -- a single hardcoded path here only ever covered the base one. The glob
  # covers all of them, present or future, without another hardcoded line
  # per persona; an unmatched glob passes through as the literal pattern
  # string under this shell's default globbing, which rotate()'s own
  # [ -f "$file" ] guard already treats as "nothing to do."
  for f in /logs/conpot*/conpot.log; do
    rotate "$f"
  done
  rotate /logs/cowrie/cowrie.log
  # #2826: plain human-readable text logs that had neither retention half --
  # the writer-side self-rotation used for the JSON sinks below doesn't apply
  # to these (no such knob exists in the vendored binaries), but they are
  # exactly the shape this loop's copytruncate rotate() already handles for
  # dionaea/cowrie/conpot above, so the fix is adding the filename, not new
  # machinery. hellpot's own -maxdepth-1-unreachable canarytokens siblings
  # get the same treatment (#120's -maxdepth 1 pruner glob for
  # /logs/canarytokens is a JSON-only reach and was never meant to cover
  # these two vendored-app subdirectories).
  rotate /logs/hellpot/HellPot.log
  rotate /logs/canarytokens/frontend/frontend.log
  rotate /logs/canarytokens/switchboard/switchboard.log

  # #120: prune self-rotated JSON files once they age past retention. The
  # currently-open file is always being actively written, so -mmin naturally
  # excludes it without a separate exclusion -- same reasoning as
  # vps/suricata-log-maintenance.sh's eve-*.json pruning. cowrie's own
  # CowrieDailyLogFile suffixes with a plain date (cowrie.json.2026-08-02);
  # the Go writers (multipot, http-honeypot for both http.json and
  # api.json) suffix with a full timestamp (multipot.json.20260802-153045).
  # Both start with a digit right after the extra dot, so one glob per
  # directory covers either shape.
  find /logs/cowrie -maxdepth 1 -name 'cowrie.json.[0-9]*' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true
  find /logs/multipot -maxdepth 1 -name 'multipot.json.[0-9]*' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true
  find /logs/http-honeypot -maxdepth 1 -name 'http.json.[0-9]*' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true
  find /logs/api-honeypot -maxdepth 1 -name 'api.json.[0-9]*' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true
  # #1389: ip-enrichment-worker's own output (OUT_DIR, default /logs/enriched)
  # now self-rotates the same way (rotate.go's outputWriter), suffixing every
  # source's output flatly in that one directory -- cowrie.json.<stamp>,
  # dionaea-incident.json.<stamp>, and so on for every source
  # discoverSources() registers, present or future. One glob covers all of
  # them, same reasoning as the conpot persona glob in the rotate() loop
  # above.
  find /logs/enriched -maxdepth 1 -name '*.json.[0-9]*' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true
  # #1389 part 2: dionaea/log_rotation_patch.py gives dionaea.json/
  # dionaea_incident.json the same self-rotation, suffixed the same way
  # (dionaea.json.<stamp>, with a further .2/.3/... suffix on the rare
  # collision -- still starts with a digit right after .json., so the same
  # glob shape covers it).
  find /logs/dionaea -maxdepth 1 -name 'dionaea.json.[0-9]*' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true
  find /logs/dionaea -maxdepth 1 -name 'dionaea_incident.json.[0-9]*' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true
  # #2196 part 1: mailoney/json_log_patch.py now self-rotates too, under
  # MAILONEY_JSON_MAX_BYTES (0 disables) -- same digit-leading suffix
  # contract (mailoney.json.<stamp>, plus .2/.3/... on same-second
  # collisions), so the sibling glob shape covers it.
  find /logs/mailoney -maxdepth 1 -name 'mailoney.json.[0-9]*' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true
  # #2196 part 2: the opt-in captured SMTP bodies under mail/ are ingest
  # staging only now -- backend-service indexes full .eml bytes into ES
  # (mailoney-mail-v1, es_importer.rs) and src/mail.rs serves reads from
  # that index, so the disk copy only needs to outlive the importer's lag.
  # Same reasoning as json_retention_min above: default to the #261
  # knob's 1/10-of-retention window rather than inventing a day count.
  # MAILONEY_MAIL_RETENTION_DAYS overrides directly.
  mail_retention_days="${MAILONEY_MAIL_RETENTION_DAYS:-$((${HONEYPOT_RETENTION_DAYS:-30} / 10))}"
  find /logs/mailoney/mail -type f -name '*.eml' -mtime "+${mail_retention_days}" -print -delete 2>/dev/null || true
  # Empty <date>/<relay-ip> leaves add nothing once their bodies are gone;
  # -delete walks depth-first and mindepth 1 keeps mail/ itself.
  find /logs/mailoney/mail -mindepth 1 -type d -empty -delete 2>/dev/null || true

  # Files visitors sent to multipot, named by their SHA-256. They are evidence,
  # so they stay for the whole retention time; the sensor stops keeping new
  # ones while its store is full, and looks again every ten minutes.
  # Unfinished ones (.part-*) belong to the sensor, which removes them itself.
  upload_retention_days="${MULTIPOT_UPLOAD_RETENTION_DAYS:-${HONEYPOT_RETENTION_DAYS:-30}}"
  find /logs/multipot/uploads -maxdepth 1 -type f ! -name '.part-*' -mtime "+${upload_retention_days}" -print -delete 2>/dev/null || true

  # #2323: zeek-proxy rotates hourly by rename-and-reopen (conn.log stays
  # open and fresh; conn-2026-08-26-13-00-00.log style stamps pile up) --
  # nothing pruned them, ~400MB/day went unreclaimed. Same staging-only
  # retention reasoning as every glob above: Filebeat tails these .log
  # files (filebeat.yml's zeek-proxy-logs input), so they need to outlive
  # ingest lag, not hold searchable history. The bare-name match covers the
  # never-reopened live file of a dead sensor too -- healthy writers keep
  # its mtime current, so -mmin never fires on it (same shape vps/
  # suricata-log-maintenance.sh uses for eve.json).
  find /logs/zeek-proxy -maxdepth 1 -name '*.log' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true
  # #3284: /logs/zeek here is an sshfs mount of the VPS, deliberately read-only
  # (fuse.sshfs ro in /etc/fstab), so a delete attempted from this container
  # fails EROFS on every file. Confirmed live: 12,390 paths printed by this
  # script's find, file count unchanged, touch and find -delete both returning
  # "Read-only file system". The 2>/dev/null above hides exactly that error.
  #
  # Retention for these files therefore lives on the VPS, in
  # vps/zeek-log-maintenance.sh, which runs where they are actually written.
  # Do not re-add a find here -- it cannot work, and it fails quietly.
  # #2323 part 2: extracted-file-importer.py copies carved bytes into ES
  # and tracks what it has seen in state/extracted-files.json, so the disk
  # copy only needs to outlive that importer's lag (IMPORT_INTERVAL=60s,
  # orders of magnitude inside the window). extract.zeek names every carve
  # <file-id>.bin, so the glob is exact.
  find /logs/zeek-proxy-extract -maxdepth 1 -name '*.bin' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true

  # #2216: nine writers had neither leg of the #120 contract at all -- no
  # self-rotation, no pruner glob -- so their sinks grew unbounded forever.
  # Their Go writers now self-rotate the same way multipot/http-honeypot do
  # (close/rename/reopen, suffixing .json.<stamp>[.N]), so the same
  # digit-leading glob shape prunes the aged-out segments here.
  find /logs/rdp-honeypot -maxdepth 1 -name 'rdp-honeypot.json.[0-9]*' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true
  find /logs/citrix-honeypot -maxdepth 1 -name 'citrix-honeypot.json.[0-9]*' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true
  find /logs/sonicwall-sma-honeypot -maxdepth 1 -name 'sonicwall-sma-honeypot.json.[0-9]*' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true
  find /logs/dns-honeypot -maxdepth 1 -name 'dns-honeypot.json.[0-9]*' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true
  find /logs/cisco-asa-honeypot -maxdepth 1 -name 'cisco-asa-honeypot.json.[0-9]*' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true
  find /logs/dicompot -maxdepth 1 -name 'dicompot.json.[0-9]*' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true
  find /logs/dnp3 -maxdepth 1 -name 'dnp3.json.[0-9]*' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true
  find /logs/endlessh -maxdepth 1 -name 'endlessh.json.[0-9]*' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true
  find /logs/ipp-printer -maxdepth 1 -name 'ipp-printer.json.[0-9]*' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true
  find /logs/coap -maxdepth 1 -name 'coap.json.[0-9]*' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true
  find /logs/camera -maxdepth 1 -name 'camera.json.[0-9]*' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true
  find /logs/opcua -maxdepth 1 -name 'opcua.json.[0-9]*' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true
  find /logs/canarytokens -maxdepth 1 -name 'canarytokens.json.[0-9]*' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true
  # #2826: elasticpot already self-rotates daily to elasticpot.json.<date>
  # (its own writer, not one of ours) -- the writer half exists, only the
  # pruner half was missing, so every generation back to first deploy was
  # still on disk. Same digit-leading glob shape covers the YYYY-MM-DD
  # suffix (the first character after the dot is always a digit).
  find /logs/elasticpot -maxdepth 1 -name 'elasticpot.json.[0-9]*' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true
  find /logs/tftp-relay -maxdepth 1 -name 'sessions.json.[0-9]*' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true
  # #2892: conpot/json_log_rotation_patch.py gives conpot.json the same
  # self-rotation the sinks above already have (close/rename/reopen at
  # CONPOT_JSON_LOG_MAX_BYTES, digit-leading .<stamp>[.N] suffix). All six
  # personas share the vendored source, so one patch produces six sinks --
  # one prune line per directory, same as the conpot.log rotate() glob
  # above cannot be reused for -maxdepth 1 find (each persona's conpot.json
  # lives in its own /logs/conpot* directory, not a shared parent).
  find /logs/conpot -maxdepth 1 -name 'conpot.json.[0-9]*' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true
  find /logs/conpot-s7-1200 -maxdepth 1 -name 'conpot.json.[0-9]*' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true
  find /logs/conpot-s7-1500 -maxdepth 1 -name 'conpot.json.[0-9]*' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true
  find /logs/conpot-iec104 -maxdepth 1 -name 'conpot.json.[0-9]*' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true
  find /logs/conpot-guardian -maxdepth 1 -name 'conpot.json.[0-9]*' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true
  find /logs/conpot-kamstrup -maxdepth 1 -name 'conpot.json.[0-9]*' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true
  # #2892: galah/json_log_rotation_patch.py gives event_log.json the same
  # close/rename/reopen self-rotation at GALAH_JSON_LOG_MAX_BYTES, digit-
  # leading .<stamp>[.N] suffix -- same shape as the conpot rows above.
  find /logs/galah -maxdepth 1 -name 'event_log.json.[0-9]*' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true
  # #2892: beelzebub/json_log_rotation_patch.py, same wrapper as galah's
  # (BEELZEBUB_JSON_LOG_MAX_BYTES, digit-leading .<stamp>[.N] suffix).
  find /logs/beelzebub -maxdepth 1 -name 'beelzebub.json.[0-9]*' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true
  # #2892: sentrypeer/json_log_rotation_patch.py, same close/rename/reopen
  # shape (SENTRYPEER_JSON_LOG_MAX_BYTES, digit-leading .<stamp>[.N] suffix)
  # patched into sentrypeer_rust::json_logger's live writer.
  find /logs/sentrypeer -maxdepth 1 -name 'sentrypeer.json.[0-9]*' -mmin "+${json_retention_min}" -print -delete 2>/dev/null || true

  sleep "$interval"
done
