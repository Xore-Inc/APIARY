#!/bin/sh
# #2024: the Keycloak backup must never keep a silently truncated
# keycloak.sql.gz. The original pipeline died here: `pg_dump | gzip` under
# dash has no pipefail, so gzip's exit status masked a dead pg_dump and a
# partial identity-database dump was kept -- with a SHA256SUMS line vouching
# for exactly the wrong bytes. Drives the REAL script end-to-end with
# `docker` shadowed on PATH (compose config/volume/run stubs;
# `exec ... pg_dump` replays either a healthy dump or one dying partway).
#
# Asserts what the issue asks: a partway pg_dump leaves no kept artifact and
# matches the existing loud-failure branch, a healthy dump produces output
# identical to gzipping that same dump directly, nothing else is lost when the
# Keycloak container is absent (but the run exits 1 since #3596), and stderr
# carries the reason. Cases 8-9 (#3596): the swarm task is found, and two
# running Postgres are refused.
#
# Cases 5-7 cover #2025: retention prunes BEFORE an upstream failure wedges
# the rest of the run, an aborted manual run under umask 022 leaves nothing
# world-readable behind, and failed compose validation leaves no empty stamp
# directory.
#
# Stdlib/tooling only (sh, gzip, sha256sum, grep); runs plain
# `sh scripts/tests/test_backup_honeypot.sh`.

set -u
cd "$(dirname "$0")/.."

SCRIPT=./backup-honeypot.sh

fails=0
t() { # t <shell-condition-text> -- run it, count failures by outcome
  if eval "$1"; then
    echo "ok - $1"
  else
    echo "not ok - $1"
    fails=$((fails + 1))
  fi
}

TD="$(mktemp -d)"
FAIL_DUMP="$TD/faildump"
HEALTHY_DUMP="$TD/healthydump"
FAKE_BIN="$TD/bin"
mkdir -p "$FAKE_BIN"

cleanup() { rm -rf "$TD"; }
trap cleanup EXIT

# --- fixtures ---------------------------------------------------------------
{
  echo "-- PostgreSQL database dump"
  i=0
  while [ $i -lt 4000 ]; do
    echo "COPY data row $i;"
    i=$((i + 1))
  done
  echo "-- PostgreSQL database dump complete"
} >"$HEALTHY_DUMP"
head -c 30000 "$HEALTHY_DUMP" >"$FAIL_DUMP" # dies without its footer

# The operator-state export succeeds unless a case says otherwise.
printf 'import sys\nsys.exit(0)\n' >"$TD/export-ok.py"

# --- docker stub ------------------------------------------------------------
# Knobs: KEYCLOAK_UP / PG_DUMP_RC / FAIL_DUMP drive the pg_dump stages,
# COMPOSE_RC simulates failing `compose config` validation, VOLUME_UP lets
# the named-volume loop reach `docker run`, and VOLUME_RUN_RC fails that
# mid-archive (#2025's upstream-failure scenario).
# #3596: the script resolves the container with `docker ps` (swarm label
# first, Compose name second); KEYCLOAK_UP=1 answers the Compose name,
# KEYCLOAK_SWARM=1 the swarm label.
cat >"$FAKE_BIN/docker" <<STUB
#!/bin/sh
[ "\$1" = compose ] && exit \${COMPOSE_RC:-0}
if [ "\$1" = ps ]; then
  case "\$*" in
    *label=com.docker.swarm.service.name=keycloak_postgres*)
      [ "\${KEYCLOAK_SWARM:-0}" = 1 ] && echo keycloak_postgres.1.abc ;;
    *name=*) [ "\${KEYCLOAK_UP:-0}" = 1 ] && echo hp-keycloak-postgres ;;
  esac
  exit 0
fi
if [ "\$1" = inspect ]; then
  [ "\${KEYCLOAK_UP:-0}" = 1 ]
  exit \$?
fi
[ "\$1" = volume ] && { [ "\${VOLUME_UP:-0}" = 1 ]; exit \$?; }
if [ "\$1" = run ]; then
  exit \${VOLUME_RUN_RC:-0}
fi
if [ "\$1" = exec ]; then
  echo "\$2" >> "\${EXEC_LOG:-/dev/null}"
  shift 2
  cat "\$FAIL_DUMP"
  exit \${PG_DUMP_RC:-0}
fi
exit 0
STUB
chmod +x "$FAKE_BIN/docker"

new_case() { # new_case -> prints "<case_dir> <stack_dir>"; caller appends /backups etc.
  _d="$TD/case$3"
  rm -rf "$_d"
  mkdir -p "$_d/stack"
  : >"$_d/stack/compose.yml"
}

run() { # run KEYCLOAK_UP PG_DUMP_RC CASEDIR [stderr-file] [dump-source]
  _up=$1
  _rc=$2
  _d=$3
  _err=${4:-/dev/null}
  _dump=${5:-$FAIL_DUMP}
  KEYCLOAK_UP=$_up PG_DUMP_RC=$_rc FAIL_DUMP="$_dump" ES_OPERATOR_STATE_SCRIPT="$TD/export-ok.py" \
    PATH="$FAKE_BIN:$PATH" RETENTION_DAYS=14 \
    STACK_DIR="$_d/stack" BACKUP_ROOT="$_d/backups" \
    sh "$SCRIPT" >"$_d/dest.txt" 2>"$_err"
}

run_with() { # run_with CASEDIR ENV=VAL... -- arbitrary stub knobs, real rc
  _d=$1
  shift
  env PATH="$FAKE_BIN:$PATH" RETENTION_DAYS=14 \
    STACK_DIR="$_d/stack" BACKUP_ROOT="$_d/backups" ES_OPERATOR_STATE_SCRIPT="$TD/export-ok.py" \
    "$@" sh "$SCRIPT" >"$_d/dest.txt" 2>"$_d/stderr.txt"
}

seed_stamp() { # seed_stamp CASEDIR DAYS_AGO -> prints the stamp dir name
  _s=$(date -u -d "-$2 days" +%Y%m%dT%H%M%SZ)
  mkdir -p "$1/backups/$_s"
  echo old >"$1/backups/$_s/marker.txt"
  echo "$_s"
}

echo "# case 1: healthy pg_dump"

new_case x x 1
ERR1="$TD/case1/stderr.txt"
run 1 0 "$TD/case1" "$ERR1" "$HEALTHY_DUMP"
DEST="$(cat "$TD/case1/dest.txt")"
t "[ -s '$DEST/keycloak.sql.gz' ]"
t "[ ! -e '$DEST/keycloak.sql' ]"
gzip -dc "$DEST/keycloak.sql.gz" >"$TD/decompressed.sql"
t "cmp -s '$TD/decompressed.sql' '$HEALTHY_DUMP'"
t "grep -q 'keycloak.sql.gz' '$DEST/SHA256SUMS'"
t "[ -s '$DEST/stack-config-state.tar.gz' ]"

echo "# case 2: pg_dump exits nonzero midway"

new_case x x 2
ERR2="$TD/case2/stderr.txt"
run 1 1 "$TD/case2" "$ERR2"
DEST="$(cat "$TD/case2/dest.txt")"
t "[ ! -e '$DEST/keycloak.sql.gz' ]"
t "[ ! -e '$DEST/keycloak.sql' ]"
t "! grep -q 'keycloak.sql' '$DEST/SHA256SUMS'"
t "grep -q 'keycloak backup failed' '$ERR2'"
t "[ -s '$DEST/stack-config-state.tar.gz' ]"

echo "# case 3: rc lost, but footer missing (truncation alone refuses)"

new_case x x 3
head -c 10000 "$HEALTHY_DUMP" >"$TD/footless"
run 1 0 "$TD/case3" "" "$TD/footless"
DEST="$(cat "$TD/case3/dest.txt")"
t "[ ! -e '$DEST/keycloak.sql.gz' ]"
t "[ ! -e '$DEST/keycloak.sql' ]"

echo "# case 4: keycloak container absent -- rest written, run fails loudly (#3596)"

new_case x x 4
ERR4="$TD/case4/stderr.txt"
run 0 0 "$TD/case4" "$ERR4"
RC4=$?
DEST="$(cat "$TD/case4/dest.txt")"
t "[ $RC4 -eq 1 ]"
t "grep -q 'NO identity dump' '$ERR4'"
t "[ ! -e '$DEST/keycloak.sql.gz' ]"
t "[ ! -e '$DEST/keycloak.sql' ]"
t "[ -s '$DEST/stack-config-state.tar.gz' ]"
t "[ -s '$DEST/SHA256SUMS' ]"

echo "# case 5: a step later in the run fails -- retention already pruned (#2025)"

new_case x x 5
D5="$TD/case5"
STALE=$(seed_stamp "$D5" 20) # beyond RETENTION_DAYS=14
FRESH=$(seed_stamp "$D5" 1)
run_with "$D5" VOLUME_UP=1 VOLUME_RUN_RC=1
RC5=$?
t "[ $RC5 -ne 0 ]"
t "[ ! -d '$D5/backups/$STALE' ]"
t "[ -f '$D5/backups/$FRESH/marker.txt' ]"
# An aborted run never echoes its destination, so find this run's stamp as
# the lexically-newest surviving directory name (stamps sort as time).
NEWEST=$(cd "$D5/backups" && ls -1 | LC_ALL=C sort | tail -n 1)
DEST="$D5/backups/$NEWEST"
t "[ \"$FRESH\" != '$NEWEST' ]"
# The run got far enough to produce the config tar before dying on its first
# volume tarball, so this is a genuinely partial stamp -- and precisely the
# situation that used to wedge pruning forever once the disk (rather than a
# stub) was what failed.
t "[ -s '$DEST/stack-config-state.tar.gz' ]"
t "[ ! -e '$DEST/SHA256SUMS' ]"

echo "# case 6: hostile umask + aborted run -- loose modes can't outlive the crash (#2025)"

new_case x x 6
D6="$TD/case6"
# The chmod -R go-rwx sat at the very END pre-fix, so any earlier abort --
# here the first volume tarball -- used to leave the completed Keycloak dump
# sitting world-readable forever. Assert against the whole backups root,
# since no echo'd destination exists for an aborted run.
(umask 022 && run_with "$D6" KEYCLOAK_UP=1 PG_DUMP_RC=0 FAIL_DUMP="$HEALTHY_DUMP" \
  VOLUME_UP=1 VOLUME_RUN_RC=1)
RC6=$?
t "[ $RC6 -ne 0 ]"
GZ=$(cd "$D6/backups" && ls -1 */keycloak.sql.gz | head -n 1)
t "[ -n '$GZ' ]"
t "[ -z \"\$(find '$D6/backups' -perm /go+rwx)\" ]"

echo "# case 7: failed validation leaves no empty stamp directory (#2025)"

new_case x x 7
D7="$TD/case7"
run_with "$D7" COMPOSE_RC=3
RC7=$?
t "[ $RC7 -ne 0 ]"
t "[ ! -d '$D7/backups' ]"

echo "# case 8: Postgres as a swarm task (#3596)"

new_case x x 8
D8="$TD/case8"
run_with "$D8" KEYCLOAK_SWARM=1 FAIL_DUMP="$HEALTHY_DUMP" EXEC_LOG="$D8/exec.log"
RC8=$?
DEST="$(cat "$D8/dest.txt")"
t "[ $RC8 -eq 0 ]"
t "[ -s '$DEST/keycloak.sql.gz' ]"
t "grep -qx 'keycloak_postgres.1.abc' '$D8/exec.log'"

echo "# case 9: swarm task AND Compose container up -- refuse, no dump (#3596)"

new_case x x 9
D9="$TD/case9"
run_with "$D9" KEYCLOAK_SWARM=1 KEYCLOAK_UP=1 FAIL_DUMP="$HEALTHY_DUMP" EXEC_LOG="$D9/exec.log"
RC9=$?
DEST="$(cat "$D9/dest.txt")"
t "[ $RC9 -eq 1 ]"
t "[ ! -e '$DEST/keycloak.sql.gz' ]"
t "[ ! -e '$D9/exec.log' ]"

echo "# case 10: installed layout -- helpers beside the script, none under STACK_DIR (#4250)"

new_case x x 10
D10="$TD/case10"
LIBX="$D10/libexec"
mkdir -p "$LIBX"
cp "$SCRIPT" "$LIBX/apiary-backup-honeypot.sh"
cp ../scripts/lib/task-container.sh "$LIBX/apiary-task-container.sh"
cat >"$LIBX/apiary-es-operator-state-backup.py" <<'PY'
import os, sys
dest = sys.argv[sys.argv.index("--dest") + 1]
os.makedirs(dest)
open(os.path.join(dest, "marker.ndjson"), "w").write("installed exporter\n")
PY
SCRIPT_SAVED=$SCRIPT
SCRIPT="$LIBX/apiary-backup-honeypot.sh"
run_with "$D10" KEYCLOAK_UP=1 FAIL_DUMP="$HEALTHY_DUMP" ES_OPERATOR_STATE_SCRIPT=
RC10=$?
SCRIPT=$SCRIPT_SAVED
DEST="$(cat "$D10/dest.txt")"
t "[ $RC10 -eq 0 ]"
t "[ -f '$DEST/es-operator-state/marker.ndjson' ]"
t "grep -q 'es-operator-state/marker.ndjson' '$DEST/SHA256SUMS'"
t "! grep -q 'missing' '$D10/stderr.txt'"

echo "# case 11: a copy that differs from REPO_DIR is reported, not fatal (#4250)"

D11="$TD/case11"
rm -rf "$D11"
mkdir -p "$D11/libexec" "$D11/repo/scripts/lib" "$D11/stack" "$D11/bin"
cp "$SCRIPT" "$D11/libexec/apiary-backup-honeypot.sh"
echo "old" >"$D11/libexec/apiary-es-operator-state-backup.py"
echo "new" >"$D11/repo/scripts/es-operator-state-backup.py"
cp "$SCRIPT" "$D11/repo/scripts/backup-honeypot.sh"
sha256sum "$D11/repo/scripts/backup-honeypot.sh" | cut -d' ' -f1 >"$D11/libexec/apiary-backup-honeypot.sh.src-sha256"
echo "stale-sha" >"$D11/libexec/apiary-es-operator-state-backup.py.src-sha256"
REPO_DIR="$D11/repo" sh "$D11/libexec/apiary-backup-honeypot.sh" --check >"$D11/out.txt" 2>"$D11/err.txt"
RC11=$?
t "[ $RC11 -eq 3 ]"
t "grep -q 'WARNING.*apiary-es-operator-state-backup.py differs' '$D11/err.txt'"
t "! grep -q 'apiary-backup-honeypot.sh differs' '$D11/err.txt'"
# make the stamp current: --check passes
sha256sum "$D11/repo/scripts/es-operator-state-backup.py" | cut -d' ' -f1 >"$D11/libexec/apiary-es-operator-state-backup.py.src-sha256"
REPO_DIR="$D11/repo" sh "$D11/libexec/apiary-backup-honeypot.sh" --check >"$D11/out.txt" 2>"$D11/err.txt"
t "[ $? -eq 0 ]"
t "grep -q 'current' '$D11/out.txt'"

echo "# case 12: no checkout to compare with -- an old install is reported by age (#4250)"

touch -d '60 days ago' "$D11/libexec/apiary-backup-honeypot.sh.src-sha256"
env -u REPO_DIR sh "$D11/libexec/apiary-backup-honeypot.sh" --check >"$D11/out.txt" 2>"$D11/err.txt"
t "[ $? -eq 3 ]"
t "grep -q 'installed more than 45 days ago' '$D11/err.txt'"
env -u REPO_DIR STALE_AFTER_DAYS=90 sh "$D11/libexec/apiary-backup-honeypot.sh" --check >"$D11/out.txt" 2>"$D11/err.txt"
t "[ $? -eq 0 ]"

echo "# case 13: a file that changes while it is packed is a named warning (#5453)"

# A tar that does the real work and then says what GNU tar says of a changing file.
cat >"$FAKE_BIN/tar" <<STUB
#!/bin/sh
$(command -v tar) "\$@" || exit \$?
case "\$*" in
  -czf*) [ -z "\${TAR_SAYS:-}" ] || { printf '%s\n' "\$TAR_SAYS" >&2; exit \${TAR_RC:-1}; } ;;
esac
STUB
chmod +x "$FAKE_BIN/tar"
CHANGED='tar: ./state/filebeat/registry/filebeat/log.json: file changed as we read it'

new_case x x 13
D13="$TD/case13"
mkdir -p "$D13/stack/state/dedupe" "$D13/alarm"
echo scratch >"$D13/stack/state/dedupe/payload-dedupe.index"
echo kept >"$D13/stack/state/dedupe/payload-dedupe.json"
run_with "$D13" KEYCLOAK_UP=1 FAIL_DUMP="$HEALTHY_DUMP" TAR_SAYS="$CHANGED" APIARY_ALARM_STATE="$D13/alarm"
RC13=$?
DEST="$(cat "$D13/dest.txt")"
t "[ $RC13 -eq 0 ]"
t "grep -q 'WARNING: changed while packed.*filebeat/log.json' '$D13/stderr.txt'"
t "grep -q 'stack-config-state.tar.gz' '$DEST/SHA256SUMS'"
t "tar -tzf '$DEST/stack-config-state.tar.gz' | grep -q 'payload-dedupe.json'"
t "! tar -tzf '$DEST/stack-config-state.tar.gz' | grep -q 'payload-dedupe.index'"
t "[ ! -e '$DEST/tar.err' ]"

echo "# case 14: any other complaint still fails the run and names the file (#5453)"

new_case x x 14
D14="$TD/case14"
mkdir -p "$D14/alarm"
run_with "$D14" TAR_SAYS="$CHANGED
tar: ./state/secret: Cannot open: Permission denied" TAR_RC=2 APIARY_ALARM_STATE="$D14/alarm"
RC14=$?
t "[ $RC14 -eq 2 ]"
t "grep -qx 'file state/secret' '$D14/alarm/backup-honeypot.service.note'"
t "[ -z \"\$(find '$D14/backups' -name SHA256SUMS)\" ]"
new_case x x 15
D15="$TD/case15"
run_with "$D15" TAR_SAYS="tar: ./state/x: File shrank by 4 bytes; padding with zeros"
RC15=$?
t "[ $RC15 -eq 1 ]"
# a deep path: only its first two parts go into the public note
new_case x x 21
D21="$TD/case21"
mkdir -p "$D21/alarm"
run_with "$D21" TAR_SAYS="tar: ./state/personas/generated-name/file: Cannot stat: No such file or directory" TAR_RC=2 APIARY_ALARM_STATE="$D21/alarm"
t "grep -qx 'file state/personas' '$D21/alarm/backup-honeypot.service.note'"
t "grep -q 'generated-name' '$D21/stderr.txt'"
rm -f "$FAKE_BIN/tar"

if [ "$(id -u)" -ne 0 ]; then
  echo "# case 16: a file that cannot be read fails the run, with the real tar"
  new_case x x 16
  D16="$TD/case16"
  mkdir -p "$D16/stack/state"
  echo x >"$D16/stack/state/locked"
  chmod 000 "$D16/stack/state/locked"
  run_with "$D16" APIARY_ALARM_STATE="$D16"
  RC16=$?
  t "[ $RC16 -ne 0 ]"
  t "grep -q 'ERROR: tar failed' '$D16/stderr.txt'"
  chmod 600 "$D16/stack/state/locked"
fi

echo "# case 17: any operator-state export failure makes the run INCOMPLETE (#5453)"

VERIFY=./verify-backup.sh
for status in 1 2 3 4; do
  new_case x x "17-$status"
  D17="$TD/case17-$status"
  printf 'import sys\nsys.exit(%s)\n' "$status" >"$D17/export.py"
  run_with "$D17" KEYCLOAK_UP=1 FAIL_DUMP="$HEALTHY_DUMP" ES_OPERATOR_STATE_SCRIPT="$D17/export.py"
  RC17=$?
  DEST="$(cat "$D17/dest.txt")"
  t "[ $RC17 -eq 1 ]"
  t "grep -q 'is INCOMPLETE' '$D17/stderr.txt'"
  t "[ -s '$DEST/SHA256SUMS' ] && [ -e '$DEST/INCOMPLETE' ] && [ ! -e '$DEST/COMPLETE' ]"
  t "! sh '$VERIFY' '$DEST' >/dev/null 2>&1"
done
new_case x x 17-none
D17="$TD/case17-none"
run_with "$D17" KEYCLOAK_UP=1 FAIL_DUMP="$HEALTHY_DUMP" ES_OPERATOR_STATE_SCRIPT="$D17/no-such.py"
t "[ $? -eq 1 ]"
t "! sh '$VERIFY' \"\$(cat '$D17/dest.txt')\" >/dev/null 2>&1"

echo "# case 18: only a run with the COMPLETE marker is verified as complete (#5453)"

new_case x x 18
D18="$TD/case18"
run_with "$D18" KEYCLOAK_UP=1 FAIL_DUMP="$HEALTHY_DUMP"
t "[ $? -eq 0 ]"
DEST="$(cat "$D18/dest.txt")"
t "[ -f '$DEST/COMPLETE' ] && [ ! -e '$DEST/INCOMPLETE' ]"
t "sh '$VERIFY' '$DEST' | grep -qx 'backup verified: $DEST'"
rm "$DEST/COMPLETE"
t "sh '$VERIFY' '$DEST' | grep -q 'made before the completion marker'"
new_case x x 19
D19="$TD/case19"
run_with "$D19"
t "[ $? -eq 1 ]"
t "! sh '$VERIFY' \"\$(cat '$D19/dest.txt')\" >/dev/null 2>&1"

echo "# case 20: retention never removes the newest good run (#5453)"

new_case x x 20
D20="$TD/case20"
OLDEST=$(seed_stamp "$D20" 40)
GOOD=$(seed_stamp "$D20" 30)
: >"$D20/backups/$GOOD/COMPLETE"
BROKEN=$(seed_stamp "$D20" 20)
: >"$D20/backups/$BROKEN/INCOMPLETE"
: >"$D20/backups/$BROKEN/SHA256SUMS"
run_with "$D20"
t "[ -d '$D20/backups/$GOOD' ]"
t "[ ! -d '$D20/backups/$OLDEST' ] && [ ! -d '$D20/backups/$BROKEN' ]"
new_case x x 22
D22="$TD/case22"
LEGACY=$(seed_stamp "$D22" 30)
: >"$D22/backups/$LEGACY/SHA256SUMS"
run_with "$D22"
t "[ -d '$D22/backups/$LEGACY' ]"
run_with "$D22" KEYCLOAK_UP=1 FAIL_DUMP="$HEALTHY_DUMP"
run_with "$D22"
t "[ ! -d '$D22/backups/$LEGACY' ]"

echo "# case 23: retention touches only its own run folders (#5453)"

new_case x x 23
D23="$TD/case23"
GOOD=$(seed_stamp "$D23" 30)
: >"$D23/backups/$GOOD/COMPLETE"
# a link named like an old run and one named like a later run, a short number
mkdir -p "$D23/elsewhere" "$D23/later" "$D23/backups/9" "$D23/backups/20200101"
echo precious >"$D23/elsewhere/file"
: >"$D23/later/COMPLETE"
: >"$D23/backups/9/COMPLETE"
ln -s "$D23/elsewhere" "$D23/backups/20200101T000000Z"
ln -s "$D23/later" "$D23/backups/29990101T000000Z"
run_with "$D23"
t "[ -f '$D23/elsewhere/file' ] && [ -L '$D23/backups/20200101T000000Z' ]"
t "[ -d '$D23/backups/$GOOD' ]"
t "[ -d '$D23/backups/9' ] && [ -d '$D23/backups/20200101' ]"

echo "----------------------------------------"
if [ "$fails" -eq 0 ]; then
  echo "all checks passed"
else
  echo "$fails check(s) FAILED"
  exit 1
fi
