#!/usr/bin/env bash
# Prove that the newest essentials backup can be restored.
#
#   scripts/backup-restore-test.sh
#
# Runs on the backup host, which has the passphrase; the work happens on the
# homeserver, which has the archive. The passphrase goes through the ssh pipe,
# the archive is unpacked into a private folder in memory that can't be swapped
# out (lib/backup-collect.sh), and that folder is removed at the end, also after
# a failure. Nothing from the archive leaves the server: this prints counts and
# names of checks only. Exit 1 when one check fails, so the timer's alarm fires.
#
#   HOMESERVER_SSH    alias (homeserver)
#   PASSPHRASE_FILE   /etc/apiary-backup.pass
#   BACKUP_DIR        /mnt/usb-recovery/apiary-backups
#   MAX_AGE_HOURS     the newest archive must be younger (48)
set -euo pipefail

host=${HOMESERVER_SSH:-homeserver}
pass=${PASSPHRASE_FILE:-/etc/apiary-backup.pass}
dir=${BACKUP_DIR:-/mnt/usb-recovery/apiary-backups}
max_age=${MAX_AGE_HOURS:-48}
self=$(cd -- "$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")" && pwd)
lib=$self/lib/backup-collect.sh
[[ -r $lib ]] || lib=$self/apiary-backup-collect.sh
[[ -s $pass ]] || {
  echo "passphrase file missing: $pass" >&2
  exit 1
}

remote=$(
  cat "$lib"
  cat <<'REMOTE'
set -uo pipefail
umask 077
dir=$1 max_age=$2
bad=0
check() { # NAME COMMAND...: the command's output may hold contents, so drop it
  local name=$1
  shift
  if "$@" >/dev/null 2>&1; then echo "ok    $name"; else echo "FAIL  $name"; bad=1; fi
}
IFS= read -r passphrase

archive=$(find "$dir" -maxdepth 1 -name 'apiary-essentials-*.tar.gz.gpg' | sort | tail -n 1)
[ -n "$archive" ] || { echo "FAIL  no archive found"; exit 1; }
echo "archive $(basename "$archive"), $(stat -c %s "$archive" | numfmt --to=iec)"

work=$(memory_dir 3g) || { echo "FAIL  no folder in memory"; exit 1; }
box=apiary-restore-test-$$
cleanup() {
  docker rm -fv "$box" >/dev/null 2>&1
  drop_memory_dir "$work"
  [ ! -e "$work" ] && echo "ok    scratch folder and container removed"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

young() { [ $(($(date +%s) - $(stat -c %Y "$archive"))) -lt $((max_age * 3600)) ]; }
checksum() { (cd "$dir" && sha256sum --status -c "$(basename "$archive").sha256"); }
check "archive is younger than $max_age hours" young
check "archive matches its checksum" checksum
mkdir "$work/gnupg" "$work/out"
unpack() {
  gpg --homedir "$work/gnupg" --batch --quiet --pinentry-mode loopback --passphrase-fd 3 \
    -d "$archive" 3<<<"$passphrase" | tar -C "$work/out" -xzf -
}
check "archive decrypts and unpacks" unpack
unset passphrase
[ "$bad" -eq 0 ] || exit 1
cd "$work/out" || exit 1
hs=homeserver
filled() { [ -n "$(find "$1" -type f -size +0 -print -quit)" ]; }

check "manifest says complete" grep -qE '^status +complete$' MANIFEST.txt
for part in installer env wireguard etc-apiary swarm-secrets backend-tls volumes; do
  check "homeserver/$part has files" filled "$hs/$part"
done
for part in env secrets traefik wireguard; do check "vps/$part has files" filled "vps/$part"; done
check "runbooks are readable" filled repo/docs
check "tunnel key is there" grep -rqE '^PrivateKey *= *[A-Za-z0-9+/]{42,43}=' "$hs/wireguard"
archives() {
  local f
  for f in "$hs"/volumes/*.tar.gz; do gzip -t "$f" && tar -tzf "$f" || return 1; done
}
check "volume archives are whole" archives
documents() { python3 -I - "$hs/es-operator-state" <<'PY'
import gzip, json, pathlib, sys
files = list(pathlib.Path(sys.argv[1]).rglob("*.ndjson*"))
rows = sum(
    1
    for f in files
    for line in (gzip.open if f.suffix == ".gz" else open)(f, "rt")
    if line.strip() and json.loads(line) is not None
)
sys.exit(0 if files and rows else 1)
PY
}
check "operator documents are valid JSON" documents
certificates() {
  local f n=0
  while IFS= read -r f; do
    grep -q 'BEGIN CERTIFICATE' "$f" || continue
    openssl x509 -in "$f" -noout || return 1
    n=$((n + 1))
  done < <(find "$hs" vps -type f \( -name '*.pem' -o -name '*.crt' \))
  [ "$n" -gt 0 ]
}
check "certificates can be read" certificates
owners() { [ -s "$hs/owners.txt" ] && [ -s vps/owners.txt ]; }
check "owner lists are there" owners

# The identity database goes into a throwaway server without a network, in
# memory without swap, of the image that runs the real one.
image=$(docker service inspect -f '{{.Spec.TaskTemplate.ContainerSpec.Image}}' keycloak_postgres 2>/dev/null)
start() {
  [ -n "$image" ] || return 1
  docker run -d --name "$box" --network none --memory 1g --memory-swap 1g --tmpfs /var/lib/postgresql \
    -e POSTGRES_HOST_AUTH_METHOD=trust -e POSTGRES_USER=keycloak -e POSTGRES_DB=keycloak \
    -e PGDATA=/var/lib/postgresql/restore "$image" || return 1
  local i
  # Two lines "ready": the first is the server of the image's own setup.
  for i in $(seq 60); do
    [ "$(docker logs "$box" 2>&1 | grep -c 'ready to accept connections')" -ge 2 ] && return 0
    sleep 1
  done
  return 1
}
load() { gzip -dc "$hs/keycloak/keycloak.sql.gz" | docker exec -i "$box" psql -q -v ON_ERROR_STOP=1 -U keycloak keycloak; }
count() { docker exec "$box" psql -At -U keycloak keycloak -c "select count(*) from $1"; }
check "throwaway database starts" start
check "identity database loads without an error" load
realms=$(count realm 2>/dev/null) users=$(count user_entity 2>/dev/null) clients=$(count client 2>/dev/null)
echo "      realms ${realms:-0}, clients ${clients:-0}, accounts ${users:-0}; files $(find . -type f | wc -l)"
populated() { [ "${realms:-0}" -ge 2 ] && [ "${users:-0}" -ge 1 ] && [ "${clients:-0}" -ge 1 ]; }
check "identity database is populated" populated
cd /
exit "$bad"
REMOTE
)

if ssh -o BatchMode=yes -o ConnectTimeout=15 "$host" \
  "sudo -n bash -c $(printf %q "$remote") restore-test $(printf %q "$dir") $(printf %q "$max_age")" <"$pass"; then
  echo "restore test passed"
else
  echo "restore test FAILED" >&2
  exit 1
fi
