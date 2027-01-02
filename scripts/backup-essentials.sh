#!/usr/bin/env bash
# backup-essentials.sh — pull the minimum state needed to rebuild the APIARY
# stack from scratch onto the homeserver's USB backup disk (the single target).
#
# This is the *rebuild* backup, deliberately not a data backup. It captures
# the things that cannot be recreated from the git repo — secrets, keys,
# certificates, the identity database, operator-edited config, and the
# operator-authored Elasticsearch documents the dashboard keeps — and
# nothing else. Everything captured here is small; the whole archive is
# on the order of 100 MB (the Arcane database dominates, see
# docs/BACKUP-ESSENTIALS.md "Archive size"), so many generations can be kept for
# a long retention window.
#
# Explicitly NOT backed up, because it is bulk capture data that the stack
# does not need in order to come back up (sizes measured on the live
# homeserver 2026-08-23):
#
#   es-data                  30 GB   Elasticsearch store — events, alerts
#   state/elasticsearch-snapshots
#                            14 GB   the ES snapshot repository itself
#   dionaea-lib              90 GB   captured malware samples
#   /var/dockge/sandbox     105 GB   Windows sandbox golden images + ISOs
#   ghidra_ollama_models     18 GB   re-pullable model weights
#   arcane-trivy-cache      5.6 GB   rebuildable scanner cache
#   reporter-data           2.8 GB   generated reports
#   ghidra_ghidra_projects  158 MB   analysis output, derived from payloads
#   pihole gravity.db /
#     pihole-FTL.db          689 MB  regenerated blocklists + DNS query log
#   all sensor logs, PCAP, Filebeat registries
#
# Losing those means a rebuilt stack starts with no history. That is the
# intended trade: this backup is about getting the stack *running* again with
# its own identity intact, not about preserving what it captured. The one
# exception, and the reason `homeserver/es-operator-state/` below exists, is
# the small set of `dashboard-*-v1` indices holding state an operator typed
# rather than captured — see the ledger in scripts/es-operator-state-backup.py.
#
# Runs on the backup host (hermes), reaching both servers over SSH.
# It only ever reads from them.
#
# Usage:
#   scripts/backup-essentials.sh            # collect and write to the homeserver USB disk
#   scripts/backup-essentials.sh --dry-run  # collect, report size, discard
#   scripts/backup-essentials.sh --list     # list what the homeserver USB disk holds
#   scripts/backup-essentials.sh --check    # exit non-zero if the newest archive
#                                            # anywhere is missing or >MAX_AGE_HOURS old,
#                                            # or the installed copy of this script is
#                                            # older than the checkout (#3709)
#
# Exit status (#3709): 0 only when every REQUIRED item was collected and the
# archive reached the homeserver USB disk. The required items are the
# installer answers file, the es-operator-state export, the Keycloak dump,
# the stack .env files, the WireGuard keys, /etc/apiary, the Swarm secrets, the sensors' private
# settings, the volumes this host has and the list of owners; a missing one, or a
# USB write that failed, makes the run exit 1 with an
# ERROR line naming it -- the archive is still written to whatever is
# reachable, because a partial backup beats none, but the unit goes red.
#
# Env:
#   HOMESERVER_SSH   ssh target for the homeserver      (default: homeserver)
#   VPS_SSH          ssh target for the VPS             (default: vps)
#   DEST_SERVER_USB  path on the homeserver's USB       (default: /mnt/usb-recovery/apiary-backups)
#   REPO_DIR         checkout to take runbooks from     (default: ~/Github/APIARY-grit;
#                    runbooks are taken from its origin/main, not its working tree)
#   RETENTION        newest archives to keep on the USB disk (default: 30)
#   RETENTION_MONTHS also keep the first archive of each of the last N calendar
#                    months, whatever their age       (default: 12, #4517)
#   MEMORY_DIR       a tmpfs folder to collect in      (default: makes one)
#   PASSPHRASE_FILE  gpg symmetric passphrase           (default: /etc/apiary-backup.pass)
#   MAX_AGE_HOURS    --check staleness threshold        (default: 48)
#   INSTALL_STAMP    sha256 stamp install-backup-essentials.sh wrote for this
#                    installed copy                     (default: <this script>.src-sha256)
#
# Restore: docs/BACKUP-ESSENTIALS.md, a copy of which rides inside every
# archive under repo/docs/ along with the rest of the runbooks. The archive is
# a plain gpg-symmetric-encrypted tar.gz — `gpg -d | tar xz` with the
# passphrase is the entire dependency chain, deliberately, so a recovery never
# needs this repo, this script, or GitHub to be reachable.

set -euo pipefail

HOMESERVER_SSH=${HOMESERVER_SSH:-homeserver}
VPS_SSH=${VPS_SSH:-vps}
DEST_SERVER_USB=${DEST_SERVER_USB:-/mnt/usb-recovery/apiary-backups}
REPO_DIR=${REPO_DIR:-$HOME/Github/APIARY-grit}
MODULE_ORG=${MODULE_ORG:-https://github.com/Xore-Inc}
RETENTION=${RETENTION:-30}
RETENTION_MONTHS=${RETENTION_MONTHS:-12}
PASSPHRASE_FILE=${PASSPHRASE_FILE:-/etc/apiary-backup.pass}
MAX_AGE_HOURS=${MAX_AGE_HOURS:-48}
SELF=$(readlink -f -- "${BASH_SOURCE[0]}")
INSTALL_STAMP=${INSTALL_STAMP:-$SELF.src-sha256}

# The container resolver the homeserver collector needs (#3596): next to the
# checkout copy in scripts/lib/, or installed beside the libexec copy by
# install-backup-essentials.sh.
TASK_CONTAINER_LIB=${TASK_CONTAINER_LIB:-}
if [ -z "$TASK_CONTAINER_LIB" ]; then
  for candidate in "$(dirname -- "$SELF")/lib/task-container.sh" "$(dirname -- "$SELF")/apiary-task-container.sh"; do
    [ -f "$candidate" ] && {
      TASK_CONTAINER_LIB=$candidate; break
    }
  done
fi
# Memory-only folders and the Swarm secrets (#5105), prepended to both collectors.
COLLECT_LIB=${COLLECT_LIB:-}
if [ -z "$COLLECT_LIB" ]; then
  for candidate in "$(dirname -- "$SELF")/lib/backup-collect.sh" "$(dirname -- "$SELF")/apiary-backup-collect.sh"; do
    [ -f "$candidate" ] && {
      COLLECT_LIB=$candidate; break
    }
  done
fi
# The operator-state exporter (#4212): shipped to the homeserver with the
# remote script instead of run from its /opt/stacks/apiary checkout, which
# nothing updates (it was still the 2026-10-18 tree). Next to the checkout
# copy, or installed beside the libexec copy by install-backup-essentials.sh.
# The pruning rule (#4517): next to the checkout copy in scripts/lib/, or installed
# beside the libexec copy by install-backup-essentials.sh.
RETENTION_LIB=${RETENTION_LIB:-}
if [ -z "$RETENTION_LIB" ]; then
  for candidate in "$(dirname -- "$SELF")/lib/backup-retention.sh" "$(dirname -- "$SELF")/apiary-backup-retention.sh"; do
    [ -f "$candidate" ] && {
      RETENTION_LIB=$candidate; break
    }
  done
fi
# A missing library is not fatal for the backup itself: pruning is skipped (it never
# deletes on a guess) and the run says so.
if [ -f "${RETENTION_LIB:-}" ]; then
  # shellcheck source=lib/backup-retention.sh
  . "$RETENTION_LIB"
fi

ES_STATE_PY=${ES_STATE_PY:-}
if [ -z "$ES_STATE_PY" ]; then
  for candidate in "$(dirname -- "$SELF")/es-operator-state-backup.py" "$(dirname -- "$SELF")/apiary-es-operator-state-backup.py"; do
    [ -f "$candidate" ] && {
      ES_STATE_PY=$candidate; break
    }
  done
fi
SSH_OPTS=(-o BatchMode=yes -o ConnectTimeout=15 -o ServerAliveInterval=15)

dry_run=0
list_only=0
check_only=0
prune_dry_run=0
for arg in "$@"; do
  case $arg in
    --dry-run) dry_run=1 ;;
    --list) list_only=1 ;;
    --check) check_only=1 ;;
    --prune-dry-run) prune_dry_run=1 ;;
    -h | --help)
      sed -n '2,60p' "$0"; exit 0
      ;;
    *)
      echo "unknown argument: $arg" >&2; exit 2
      ;;
  esac
done

log() { printf '[backup-essentials] %s\n' "$*" >&2; }
fail() {
  printf '[backup-essentials] ERROR: %s\n' "$*" >&2; exit 1
}

# --- installed-copy staleness (#3709) ---------------------------------------
#
# The systemd unit runs a copy in /usr/local/libexec (SELinux blocks exec from
# /home), so a `git pull` changes nothing the timer runs until the installer is
# re-run. That went unnoticed for six weeks: the copy running on the backup
# host predated the es-operator-state export, and every archive since silently
# lacked the dashboard operator state (incident #3708). install-backup-essentials.sh
# stamps the sha256 of the checkout script it copied; compare it with the
# checkout's current one. Sets installed_stale=1 and says so loudly. Silent
# only when running the checkout copy in place or when there is no checkout.
installed_stale=0
# Compared with origin/main, not with the checkout's working tree: REPO_DIR is
# ~/Github/APIARY-grit, which sits on grit-base and lags main, so comparing
# with its files warned on every run. The fetch is best effort (offline or
# no credentials: the last fetched origin/main is used); with no origin/main
# ref at all it falls back to the working-tree file.
main_blob_sha256() {
  local rel=$1
  if [ -e "$REPO_DIR/.git" ] && git -C "$REPO_DIR" rev-parse --verify -q origin/main >/dev/null 2>&1; then
    git -C "$REPO_DIR" show "origin/main:$rel" 2>/dev/null | sha256sum | cut -d" " -f1 || true
  elif [ -f "$REPO_DIR/$rel" ]; then
    sha256sum -- "$REPO_DIR/$rel" | cut -d' ' -f1
  fi
}
check_installed_copy() {
  local src=$REPO_DIR/scripts/backup-essentials.sh have want
  [ -d "$REPO_DIR" ] || return 0
  [ "$SELF" = "$(readlink -f -- "$src")" ] && return 0
  [ ! -e "$REPO_DIR/.git" ] || timeout 30 git -C "$REPO_DIR" fetch -q origin main 2>/dev/null || true
  want=$(main_blob_sha256 scripts/backup-essentials.sh)
  [ -n "$want" ] || return 0
  have=$(cut -d' ' -f1 "$INSTALL_STAMP" 2>/dev/null || true)
  if [ -z "$have" ]; then
    installed_stale=1
    log "WARNING: installed copy $SELF has no install stamp ($INSTALL_STAMP) -- it predates stamping and is probably stale; re-run the installer from an up-to-date checkout: sudo scripts/install-backup-essentials.sh"
  elif [ "$have" != "$want" ]; then
    installed_stale=1
    log "WARNING: installed copy $SELF differs from origin/main scripts/backup-essentials.sh -- re-run the installer from an up-to-date checkout: sudo scripts/install-backup-essentials.sh"
  fi
}

stamp=$(date -u +%Y%m%dT%H%M%SZ)
base="apiary-essentials-$stamp"

# --- listing mode -----------------------------------------------------------

if [ "$list_only" -eq 1 ]; then
  printf '\n== %s:%s\n' "$HOMESERVER_SSH" "$DEST_SERVER_USB"
  ssh "${SSH_OPTS[@]}" "$HOMESERVER_SSH" \
    "ls -lh '$DEST_SERVER_USB'/apiary-essentials-*.tar.gz* 2>/dev/null" || echo "  (nothing)"
  exit 0
fi

# --- pruning dry run (#4517) ------------------------------------------------
#
# Shows what the retention rule would delete from the USB disk right now and what
# it keeps, without writing or deleting anything. RETENTION=5 makes the monthly
# keepers visible on a disk that holds fewer than 30 archives.

if [ "$prune_dry_run" -eq 1 ]; then
  declare -F backup_retention_prune_list >/dev/null || fail "backup-retention.sh not found (set RETENTION_LIB or re-run install-backup-essentials.sh)"
  listing=$(ssh "${SSH_OPTS[@]}" "$HOMESERVER_SSH" "ls -1 '$DEST_SERVER_USB'" 2>/dev/null) ||
    fail "could not list $HOMESERVER_SSH:$DEST_SERVER_USB"
  doomed=$(printf '%s\n' "$listing" | backup_retention_prune_list "$RETENTION" "$RETENTION_MONTHS")
  total=$(printf '%s\n' "$listing" | grep -c 'apiary-essentials-.*\.tar\.gz\.gpg$' || true)
  log "retention: newest $RETENTION + first of each of the last $RETENTION_MONTHS months; $total archives on disk"
  printf '%s\n' "$listing" | grep 'apiary-essentials-.*\.tar\.gz\.gpg$' | while IFS= read -r name; do
    if printf '%s\n' "$doomed" | grep -qxF -- "$name"; then echo "  DELETE $name"; else echo "  keep   $name"; fi
  done
  exit 0
fi

# --- freshness check ---------------------------------------------------------
#
# For a health sweep or manual audit: the timer can silently stop existing
# (a rebuild that drops the unit, an installer never re-run) with nothing
# noticing until someone needs a restore. This finds the newest archive
# on the homeserver USB disk and fails loudly if it is missing or stale.

if [ "$check_only" -eq 1 ]; then
  check_installed_copy
  newest=0
  remote_t=$(ssh "${SSH_OPTS[@]}" "$HOMESERVER_SSH" \
    "find '$DEST_SERVER_USB' -maxdepth 1 -name 'apiary-essentials-*.tar.gz*' ! -name '*.sha256' -printf '%T@\n' 2>/dev/null | sort -rn | head -1" \
    2>/dev/null || true)
  remote_t=${remote_t%.*}
  [ -n "$remote_t" ] && [ "$remote_t" -gt "$newest" ] && newest=$remote_t

  [ "$newest" -gt 0 ] || fail "no essentials archive found on the homeserver USB disk"
  age_h=$((($(date +%s) - newest) / 3600))
  [ "$age_h" -le "$MAX_AGE_HOURS" ] ||
    fail "newest essentials archive is ${age_h}h old (> ${MAX_AGE_HOURS}h) — check apiary-backup-essentials.timer"
  [ "$installed_stale" -eq 0 ] || fail "installed copy of this script is stale (see WARNING above) -- the timer is not running the code in the checkout"
  log "newest essentials archive is ${age_h}h old — OK"
  exit 0
fi

# --- preflight --------------------------------------------------------------

check_installed_copy

[ -n "$TASK_CONTAINER_LIB" ] && [ -r "$TASK_CONTAINER_LIB" ] ||
  fail "task-container helper not found next to $SELF (scripts/lib/task-container.sh or apiary-task-container.sh); re-run: sudo $REPO_DIR/scripts/install-backup-essentials.sh"

[ -n "$COLLECT_LIB" ] && [ -r "$COLLECT_LIB" ] ||
  fail "collect helper not found next to $SELF (scripts/lib/backup-collect.sh or apiary-backup-collect.sh); re-run: sudo $REPO_DIR/scripts/install-backup-essentials.sh"

for host in "$HOMESERVER_SSH" "$VPS_SSH"; do
  ssh "${SSH_OPTS[@]}" "$host" true 2>/dev/null ||
    fail "cannot reach '$host' over SSH — check the alias and that ~/.ssh/id_ed25519_honeypot is in place"
done
ssh "${SSH_OPTS[@]}" "$HOMESERVER_SSH" 'sudo -n true' 2>/dev/null ||
  fail "passwordless sudo is not available on '$HOMESERVER_SSH'; the stack .env files are root-owned and unreadable without it"

if [ "$dry_run" -eq 0 ]; then
  command -v gpg >/dev/null || fail "gpg not installed; archives are only ever written encrypted"
  [ -s "$PASSPHRASE_FILE" ] ||
    fail "passphrase file '$PASSPHRASE_FILE' missing or empty — run scripts/install-backup-essentials.sh"
fi

# Everything collected stays in memory until it is encrypted (#5105). The unit
# sets MEMORY_DIR to its own folder under /run and may not swap; a run by hand
# makes one. Never a folder on a disk.
# shellcheck source=lib/backup-collect.sh
. "$COLLECT_LIB"
if [ -n "${MEMORY_DIR:-}" ]; then
  [ "$(stat -f -c %T "$MEMORY_DIR" 2>/dev/null)" = tmpfs ] || fail "MEMORY_DIR=$MEMORY_DIR is not in memory (tmpfs)"
  scratch=$(mktemp -d -p "$MEMORY_DIR" apiary-backup.XXXXXX)
  # A folder comes back with the mode it had, and some don't allow writing.
  trap 'chmod -R u+rwX "$scratch" || true; rm -rf "$scratch"' EXIT
else
  scratch=$(memory_dir 4g) || fail "could not make a folder in memory (needs sudo without a password)"
  trap 'drop_memory_dir "$scratch"' EXIT
fi
trap 'exit 1' HUP INT TERM
staging=$scratch/collected
workdir=$scratch/out
mkdir -m 700 "$staging" "$workdir"

# --- homeserver -------------------------------------------------------------
#
# Collected remotely into a temp dir and streamed back as one tar, rather than
# scp'ing file by file: almost everything here is root-owned (the stack .env
# files are 0600 github-deploy-runner, the WireGuard key is 0600 root), so it
# all has to be read under sudo on the far side anyway, and one stream beats
# ~50 round trips. The remote script writes the tar to fd 3 and every
# diagnostic to stderr, so nothing can corrupt the stream.

log "collecting homeserver state"
mkdir -p "$staging/homeserver"
# task_container (scripts/lib/task-container.sh, #3596) is prepended to the
# remote script: the far side has no checkout to source it from.
{
  cat -- "$TASK_CONTAINER_LIB" "$COLLECT_LIB"
  printf 'ES_STATE_PY_B64=%s\n' "$([ -n "$ES_STATE_PY" ] && base64 -w0 -- "$ES_STATE_PY")"
  cat
} <<'REMOTE' |
set -euo pipefail
exec 3>&1 1>&2

stage=$(memory_dir 4g)
trap 'drop_memory_dir "$stage"' EXIT
trap 'exit 1' HUP INT TERM PIPE

stacks=/var/dockge/stacks

# Every stack's .env — the single most important thing here. These hold the
# generated secrets, OIDC client secrets and host-specific settings that exist
# nowhere in git; deploy.yml has always rsync-excluded them precisely so they
# survive a deploy, which also means nothing else ever copies them anywhere.
mkdir -p "$stage/env"
for dir in "$stacks"/*/; do
  [ -f "$dir/.env" ] || continue
  cp -p -- "$dir/.env" "$stage/env/$(basename "$dir").env"
done
echo "  env: $(find "$stage/env" -type f | wc -l) stack .env files"

# Secret files kept beside a stack rather than inside its .env.
mkdir -p "$stage/secrets"
while IFS= read -r -d '' f; do
  rel=${f#"$stacks"/}
  mkdir -p "$stage/secrets/$(dirname "$rel")"
  cp -p -- "$f" "$stage/secrets/$rel"
done < <(find "$stacks" -mindepth 3 -maxdepth 3 -path '*/secrets/*' -type f -print0 2>/dev/null)
echo "  secrets: $(find "$stage/secrets" -type f | wc -l) files"

# WireGuard. The private key here is what makes the homeserver's peer record
# on the VPS valid — reusing it on a rebuild means the tunnel comes straight
# back with no coordinated key rotation on the far side.
if [ -d /etc/wireguard ]; then
  mkdir -p "$stage/wireguard"
  cp -a /etc/wireguard/. "$stage/wireguard/"
  echo "  wireguard: $(find "$stage/wireguard" -type f | wc -l) files"
fi

# #3577: the backend's private TLS CA (key, index, issued client bundles not
# yet moved) and the issued server certificates. The CA key exists nowhere
# else; losing it means re-issuing every certificate from a new CA.
for tls_dir in /etc/apiary/backend-tls-ca /etc/apiary/backend-tls; do
  [ -d "$tls_dir" ] || continue
  mkdir -p "$stage/backend-tls/$(basename "$tls_dir")"
  cp -a "$tls_dir/." "$stage/backend-tls/$(basename "$tls_dir")/"
done
[ ! -d "$stage/backend-tls" ] || echo "  backend-tls: $(find "$stage/backend-tls" -type f | wc -l) files"

# Everything else in /etc/apiary (#5105): service identities, Elasticsearch users
# and CA, feed keys, sandbox keys, firewall lists. Most of it was made on this
# host and exists nowhere else. Dated .bak copies stay out.
if [ -d /etc/apiary ]; then
  mkdir -p "$stage/etc-apiary"
  tar -C /etc/apiary --exclude='*.bak*' --exclude=./backend-tls --exclude=./backend-tls-ca -cf - . |
    tar -C "$stage/etc-apiary" -xpf -
  echo "  etc-apiary: $(find "$stage/etc-apiary" -type f | wc -l) files"
fi

# The rules publisher's catalogue (who approved which rule) and deny list exist
# only on this host (#5329). Its token stays out: a token is replaced, not restored.
if [ -d /etc/apiary-rules-publish ]; then
  mkdir -p "$stage/etc-apiary-rules-publish"
  tar -C /etc/apiary-rules-publish --exclude='./token*' --exclude='*.bak*' -cf - . |
    tar -C "$stage/etc-apiary-rules-publish" -xpf -
  echo "  etc-apiary-rules-publish: $(find "$stage/etc-apiary-rules-publish" -type f | wc -l) files"
fi

# The Swarm secrets of the services on this node (#5105).
if [ "$(docker info --format '{{.Swarm.ControlAvailable}}' 2>/dev/null)" = true ]; then
  collect_swarm_secrets "$stage/swarm-secrets"
  docker secret ls --format '{{.Name}}' | sort > "$stage/swarm-secrets.names"
fi

# The private settings of the sensors, which exist on this host only (#5355).
collect_sensor_settings /opt/stacks/apiary/state "$stage/sensor-settings" ||
  echo "  sensor settings: ERROR: the sensor services can't be read" >&2

# The installer's answers file. install-homeserver.sh refuses to run without
# one, and it holds the real hostnames, key paths and git remote that
# install-homeserver.conf.example only placeholds. It lives on the root
# filesystem -- exactly what a reinstall wipes -- so a rebuild that starts
# from a wiped disk has no way to reconstruct it. Collected under sudo
# because it is 0600 and owned by the operator, not root.
#
# Where the answers file really lives (#3709): the installer takes --config
# <path>, so there is no canonical home. install.sh --profile home defaults to
# /etc/apiary/install-home.conf; the live homeserver keeps its copies in
# /root/apiary-install/ and /home/<user>/install/. The old glob
# (/root/ and /home/*/ directly) matched none of them, so every archive since
# the file was moved lacked it. Every plausible location is collected, under a
# name derived from the full source path so two copies can never collide, with
# mtimes kept so the newest is identifiable on restore. *.bak-* siblings are
# deliberately not matched.
mkdir -p "$stage/installer"
for conf in /etc/apiary/install-home.conf \
            /root/install-homeserver.conf /root/apiary-install/install-homeserver.conf \
            /home/*/install-homeserver.conf /home/*/install/install-homeserver.conf; do
  [ -f "$conf" ] || continue
  dest=$(printf '%s' "${conf#/}" | tr '/' '_')
  cp -p -- "$conf" "$stage/installer/$dest"
  chmod 600 "$stage/installer/$dest"
done
if [ "$(find "$stage/installer" -type f | wc -l)" -gt 0 ]; then
  echo "  installer: $(find "$stage/installer" -type f | wc -l) answers file(s)"
else
  rmdir "$stage/installer"
  echo "  installer: NO install-homeserver.conf found -- REQUIRED item missing, a restore will need one written by hand" >&2
fi

# Technitium DNS (replaced Pi-hole 2026-09-03): hand-maintained config only.
# Query logs and statistics databases are rebuildable bulk and are skipped;
# zones, settings and blocklist config come along so the server returns with
# the same behaviour. The .env (LAN_IP etc.) is captured separately with the
# other stack env files.
tns_src=$stacks/technitium/config
if [ -d "$tns_src" ]; then
  mkdir -p "$stage/technitium"
  # Everything except logs*, the stats databases, the blocklists/ download
  # cache and cache.bin (the DNS answer cache): 2026-12-11 those two were 107 MB
  # and 8 MB of the archive, and Technitium re-downloads the lists named in
  # blocklist.config on its own (#4495).
  for f in "$tns_src"/*; do
    base=$(basename "$f")
    case "$base" in
      log*|*queryLogs*|*stats*|blocklists|cache.bin) continue ;;
    esac
    cp -a "$f" "$stage/technitium/"
  done
  echo "  technitium: config only (query logs, stats, blocklist downloads and DNS cache deliberately skipped)"
  # Its Compose file is not part of this repository (#5404), so a rebuild needs
  # the copy from here: the installer reads it as TECHNITIUM_STACK_DIR.
  mkdir -p "$stage/technitium-stack"
  for f in compose.yml image/Dockerfile; do
    [ -f "$stacks/technitium/$f" ] || continue
    mkdir -p "$(dirname "$stage/technitium-stack/$f")"
    cp -p -- "$stacks/technitium/$f" "$stage/technitium-stack/$f"
  done
fi

# Keycloak identity database. A pg_dump, not a tar of the live PGDATA: the
# volume is 88 MB of running Postgres whose on-disk state is only consistent
# if the server is stopped, and a dump restores into any future Postgres
# version rather than pinning the rebuild to 18.6. This is the realm, the
# clients, their secrets and every user account.
#
# The container is resolved, not named (#3596): the swarm task of
# keycloak_postgres first, the Compose hp-keycloak-postgres second
# (task_container, prepended to this remote script from scripts/lib). A dump
# that is missing, fails, or lacks pg_dump's completion footer leaves no
# keycloak.sql.gz, and the required-item check below turns the run red.
# pg_dump 18 writes `\unrestrict <key>` and blank lines after the footer
# (it is the 5th line from the end today), hence the 20-line window.
if pg_ctr=$(task_container keycloak_postgres hp-keycloak-postgres); then
  mkdir -p "$stage/keycloak"
  if docker exec "$pg_ctr" \
       pg_dump -U keycloak -d keycloak --clean --if-exists > "$stage/keycloak/keycloak.sql" &&
     [ -s "$stage/keycloak/keycloak.sql" ] &&
     tail -n 20 "$stage/keycloak/keycloak.sql" | grep -q "PostgreSQL database dump complete" &&
     gzip -9 < "$stage/keycloak/keycloak.sql" > "$stage/keycloak/keycloak.sql.gz"; then
    rm -f "$stage/keycloak/keycloak.sql"
    echo "  keycloak: pg_dump from $pg_ctr $(du -h "$stage/keycloak/keycloak.sql.gz" | cut -f1)"
  else
    rm -f "$stage/keycloak/keycloak.sql" "$stage/keycloak/keycloak.sql.gz"
    echo "  keycloak: ERROR: pg_dump from $pg_ctr FAILED (exit status, empty output or no completion footer)" >&2
  fi
else
  echo "  keycloak: ERROR: no running Keycloak Postgres (swarm keycloak_postgres or Compose hp-keycloak-postgres) -- no identity dump in this archive" >&2
fi

# The dashboard's operator-authored Elasticsearch documents (#3323).
#
# This script deliberately takes no Elasticsearch data, and `es-data` is
# where the dashboard keeps more than telemetry: the admin config singleton,
# the user projections and their preferences, alert acknowledgements,
# canarytoken and bait-credential definitions, the manual IP block list,
# report definitions, workbench recipes, ML anomaly acks and submitted
# problem reports. An operator types those; no pipeline regenerates them;
# and until this step existed they were in no backup anywhere -- the
# settings runbook claimed a snapshot policy covered them, and no SLM
# policy has ever existed (docs/BACKUP-ESSENTIALS.md, History).
#
# A few megabytes, exported as mapping + compressed NDJSON, so they ride along in an archive
# that already goes to the homeserver USB disk, off this host. The index list and
# its deliberate exclusions live in the tool, not here.
#
# The tool runs on this side of the SSH hop, against the deployed checkout
# at /opt/stacks/apiary -- the same tree the volumes above come from. It is
# best effort in the same way the Keycloak dump is: its failure is a loud
# warning, not a reason to abandon an archive that has already collected
# the secrets.
es_state_script=$stage/.es-operator-state-backup.py
[ -z "$ES_STATE_PY_B64" ] || printf %s "$ES_STATE_PY_B64" | base64 -d > "$es_state_script"
if [ -s "$es_state_script" ] && command -v python3 >/dev/null 2>&1; then
  python3 -I "$es_state_script" --dest "$stage/es-operator-state" \
    || echo "  es-operator-state: export FAILED -- this archive does NOT carry dashboard config/users/alert state" >&2
else
  echo "  es-operator-state: exporter not shipped (es-operator-state-backup.py not found next to the backup script), or no python3 -- operator state NOT in this archive" >&2
fi
rm -f "$es_state_script"

# Small config-bearing volumes. Anything holding capture data or a rebuildable
# cache is left out; see this script's header for the full excluded list and
# the sizes that motivated it.
#
#   dashboard-state              dashboard settings, users, audit log
#   honeypot-arcane_arcane-data  Arcane's project + gitops-sync definitions
#   honeypot-elk_evebox-config   EveBox configuration
#   honeypot-canarytokens_canarytokens-redis-data
#                                the canarytoken definitions themselves
#   honeypot-dashboard_es-importer-state
#                                importer cursors — tiny, avoids a full replay
# Same #2348 digest pin as backup-honeypot.sh (#1955 policy form) -- the
# on-host copy's header carries the full rationale; this sibling pull is
# the same unowned input from the workstation side.
collect_volumes "$stage/volumes" \
  busybox:1.36@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662 \
  dashboard-state honeypot-arcane_arcane-data honeypot-elk_evebox-config \
  honeypot-canarytokens_canarytokens-redis-data honeypot-dashboard_es-importer-state ||
  echo "  volumes: ERROR: the list of volumes can't be read" >&2

# Reference material for whoever does the rebuild. Not restorable state — it
# is the "what did this box actually look like" notes that are painful to
# reconstruct from memory at 3am.
mkdir -p "$stage/manifest"
{
  echo "# collected $(date -u +%FT%TZ) on $(hostname)"
  echo; echo "## stacks"; ls "$stacks"
  echo; echo "## docker volumes"; docker volume ls
  echo; echo "## running containers"; docker ps --format '{{.Names}}\t{{.Image}}\t{{.Status}}'
  echo; echo "## disks"; lsblk -o NAME,SIZE,TYPE,FSTYPE,MOUNTPOINT,LABEL
  echo; echo "## filesystem usage"; df -hT
  echo; echo "## wireguard"; wg show 2>/dev/null || echo "(wg not available)"
} > "$stage/manifest/homeserver.txt" 2>&1 || true

list_owners "$stage"
tar -C "$stage" -cf - . >&3
REMOTE
  ssh "${SSH_OPTS[@]}" "$HOMESERVER_SSH" 'sudo bash -s' | tar -C "$staging/homeserver" -xf -

# --- vps --------------------------------------------------------------------

log "collecting VPS state"
mkdir -p "$staging/vps"
{
  cat -- "$COLLECT_LIB"
  cat
} <<'REMOTE' | ssh "${SSH_OPTS[@]}" "$VPS_SSH" 'bash -s' |
set -euo pipefail
exec 3>&1 1>&2

stage=$(memory_dir 4g)
trap 'drop_memory_dir "$stage"' EXIT
trap 'exit 1' HUP INT TERM PIPE

# The VPS's whole configuration surface is well under a megabyte. Its scripts
# and compose file live in git, but .env, the OIDC client secrets and the
# Traefik origin certificates do not — and deploy.yml explicitly refuses to
# overwrite traefik/ for exactly that reason, so this is their only copy.
if [ -f /root/vps/.env ]; then
  mkdir -p "$stage/env"; cp /root/vps/.env "$stage/env/vps.env"
fi
for dir in secrets traefik; do
  [ -d "/root/vps/$dir" ] || continue
  mkdir -p "$stage/$dir"; cp -a "/root/vps/$dir/." "$stage/$dir/"
done
if [ -d /etc/wireguard ]; then
  mkdir -p "$stage/wireguard"; cp -a /etc/wireguard/. "$stage/wireguard/"
fi
if [ -d /etc/apiary ]; then
  mkdir -p "$stage/etc-apiary"
  tar -C /etc/apiary --exclude='*.bak*' -cf - . | tar -C "$stage/etc-apiary" -xpf -
fi
if [ "$(docker info --format '{{.Swarm.ControlAvailable}}' 2>/dev/null)" = true ]; then
  collect_swarm_secrets "$stage/swarm-secrets"
fi
echo "  vps: $(find "$stage" -type f | wc -l) files"

# Reference notes only. Every probe here is best-effort: a missing tool, or a
# `head` closing the pipe on a long ruleset and SIGPIPE-ing the producer, must
# never abort the collection that has already succeeded above.
mkdir -p "$stage/manifest"
{
  echo "# collected $(date -u +%FT%TZ) on $(hostname)"
  echo; echo "## running containers"
  docker ps --format '{{.Names}}\t{{.Image}}\t{{.Status}}' 2>/dev/null || echo "(docker unavailable)"
  echo; echo "## addresses"; ip -brief address 2>/dev/null || true
  echo; echo "## wireguard"; wg show 2>/dev/null || echo "(wg not available)"
  echo; echo "## nftables ruleset"
  nft list ruleset 2>/dev/null | head -400 || true
} > "$stage/manifest/vps.txt" 2>&1 || true

list_owners "$stage"
tar -C "$stage" -cf - . >&3
REMOTE
  tar -C "$staging/vps" -xf -

# --- required items (#3709) --------------------------------------------------
#
# Checked here, on the staged tree, rather than trusted from the remote side's
# own diagnostics: those were all "echo and carry on", which is how an archive
# with no installer conf and no operator state was written, logged as
# success, and sat in three places until the restore in #3708 needed them. A
# missing item does not stop the archive being written (the other contents
# are still worth having) but is collected into `missing`, named in the run's
# output, recorded in MANIFEST.txt, and turns the exit status non-zero.

missing=()
nonempty_dir() { [ -d "$1" ] && [ -n "$(find "$1" -type f -size +0 -print -quit 2>/dev/null)" ]; }
hs=$staging/homeserver
nonempty_dir "$hs/installer" || missing+=("installer answers file (homeserver/installer/)")
[ -s "$hs/es-operator-state/MANIFEST.txt" ] ||
  missing+=("dashboard operator-state export (homeserver/es-operator-state/)")
[ -s "$hs/keycloak/keycloak.sql.gz" ] ||
  missing+=("Keycloak dump (homeserver/keycloak/keycloak.sql.gz)")
[ -n "$(find "$hs/env" -name '*.env' -size +0 -print -quit 2>/dev/null)" ] ||
  missing+=("stack .env files (homeserver/env/)")
# Only on a host that runs the DNS server: its .env is what says so.
if [ -f "$hs/env/technitium.env" ]; then
  nonempty_dir "$hs/technitium" || missing+=("DNS zones and settings (homeserver/technitium/)")
  [ -s "$hs/technitium-stack/compose.yml" ] ||
    missing+=("the DNS server's Compose file (homeserver/technitium-stack/)")
fi
nonempty_dir "$hs/wireguard" || missing+=("WireGuard keys (homeserver/wireguard/)")
nonempty_dir "$hs/etc-apiary" || missing+=("host keys and identities (homeserver/etc-apiary/)")
nonempty_dir "$hs/swarm-secrets" || missing+=("Swarm secrets (homeserver/swarm-secrets/)")
# The export as it arrived here, read the way a restore reads it (#5610).
if [ -s "$hs/es-operator-state/MANIFEST.txt" ] &&
  ! state_report=$(python3 -I "${ES_STATE_PY:-es-operator-state-backup.py}" --verify "$hs/es-operator-state" 2>&1); then
  missing+=("part of the dashboard operator state, see homeserver/es-operator-state/MANIFEST.txt")
  log "operator state: $(grep -v '^ok ' <<<"$state_report" || true)"
fi
# A list that couldn't be read, or an empty one, is never "nothing to do" (#5355).
if [ -s "$hs/volumes.names" ]; then
  while IFS= read -r name; do
    gzip -t "$hs/volumes/$name.tar.gz" 2>/dev/null && tar -tzf "$hs/volumes/$name.tar.gz" >/dev/null 2>&1 ||
      missing+=("the volume $name (homeserver/volumes/$name.tar.gz)")
  done <"$hs/volumes.names"
else
  missing+=("the list of volumes (homeserver/volumes.names)")
fi
settings_list=$hs/sensor-settings.names
settings_gone=()
settings_known=${XDG_STATE_HOME:-$HOME/.local/state}/apiary/sensor-settings.names
if [ -s "$settings_list" ]; then
  while IFS= read -r name; do
    [ -n "$(find "$hs/sensor-settings/$name" -type f -size +0 -print -quit 2>/dev/null)" ] ||
      missing+=("private settings of a sensor (homeserver/sensor-settings/$name)")
  done <"$settings_list"
  # An add-on can be removed on purpose, so this is a warning.
  if [ -s "$settings_known" ]; then
    mapfile -t settings_gone < <(LC_ALL=C comm -13 <(LC_ALL=C sort "$settings_list") <(LC_ALL=C sort "$settings_known"))
  fi
  for name in "${settings_gone[@]+"${settings_gone[@]}"}"; do
    log "WARNING: sensor settings '$name' were in the last archive, and no sensor stack uses them any more"
  done
else
  missing+=("the list of the sensors' private settings (homeserver/sensor-settings.names)")
fi
for part in homeserver vps; do
  owners_complete "$staging/$part" ||
    missing+=("owner and mode of every file ($part/owners.txt doesn't match what was collected)")
done
# Secrets no running service on the homeserver or the VPS uses. Not an error:
# those of one-off jobs are always here. The restore page says how to make them.
secrets_not_copied=()
if [ -s "$hs/swarm-secrets.names" ]; then
  mapfile -t secrets_not_copied < <(
    find "$hs/swarm-secrets" "$staging/vps/swarm-secrets" -type f -printf '%f\n' 2>/dev/null |
      sort -u | comm -13 - "$hs/swarm-secrets.names"
  )
fi
for item in "${missing[@]+"${missing[@]}"}"; do
  [ -n "$item" ] && log "ERROR: REQUIRED item missing: $item"
done

# --- runbooks ---------------------------------------------------------------
#
# The archive carries the repo's own documentation and operational scripts.
# Without this, a rebuild that starts from one of these USB sticks has every
# secret in the fleet and no instructions for what to do with them -- the
# restore procedure, the stack start order, the disk layout and the Keycloak
# runbook would all live only in git, on a host you are trying to reach from a
# machine you have not rebuilt yet. It is under 10 MB; there is no reason for
# it not to travel with the secrets it explains.
#
# Only text and scripts are taken. The repo's heavy directories (container
# build contexts, vendored assets) are reproducible from git and are not the
# point of this copy.

# The runbooks of a part that has its own repository (docs/MODULES.md), at the commit
# modules/lock.json pins on origin/main. The bare clone stays in the cache, so a run without
# GitHub still has them.
module_runbooks() { # <repository> [<path>...], without a path all of it
  local repo=$1 commit clone
  shift
  commit=$(git -C "$REPO_DIR" show origin/main:modules/lock.json 2>/dev/null |
    sed -n "/\"$repo\"/,/}/s/.*\"commit\": \"\([0-9a-f]\{40\}\)\".*/\1/p")
  [ -n "$commit" ] || return 1
  clone=${XDG_CACHE_HOME:-$HOME/.cache}/apiary/repos/$repo.git
  [ -d "$clone" ] || git init -q --bare "$clone" || return 1
  git -C "$clone" cat-file -e "$commit^{commit}" 2>/dev/null ||
    timeout 120 git -C "$clone" fetch -q --depth 1 "$MODULE_ORG/$repo.git" "$commit" || return 1
  mkdir -p "$staging/repo/modules/$repo"
  git -C "$clone" archive "$commit" -- "$@" | tar -C "$staging/repo/modules/$repo" -xf - || return 1
  log "runbooks of $repo from its pinned commit ${commit:0:9}"
}

require_runbooks() { # as module_runbooks; a missing part fails the run, not the archive
  module_runbooks "$@" && return
  missing+=("runbooks of $1 (repo/modules/$1/)")
  log "ERROR: REQUIRED item missing: ${missing[-1]}"
}

if [ -d "$REPO_DIR/docs" ]; then
  log "collecting runbooks from $REPO_DIR"
  mkdir -p "$staging/repo"
  # From origin/main, never the checkout's working tree: REPO_DIR is a grit
  # base whose HEAD is a detached agent base that lags main or carries
  # half-finished work. `git archive` of the freshly fetched origin/main gives
  # the runbooks as merged. Without a usable origin/main (no .git, offline with
  # no ref ever fetched) the working tree is the fallback, and says so.
  runbook_src="working tree"
  if [ -e "$REPO_DIR/.git" ]; then
    timeout 30 git -C "$REPO_DIR" fetch -q origin main 2>/dev/null || true
    if git -C "$REPO_DIR" rev-parse --verify -q origin/main >/dev/null 2>&1; then
      runbook_paths=()
      for rb in docs README.md SECURITY.md factory-reset.sh scripts analysis; do
        git -C "$REPO_DIR" cat-file -e "origin/main:$rb" 2>/dev/null && runbook_paths+=("$rb")
      done
      if [ "${#runbook_paths[@]}" -gt 0 ] &&
        git -C "$REPO_DIR" archive origin/main -- "${runbook_paths[@]}" 2>/dev/null |
        tar -C "$staging/repo" -xf - 2>/dev/null; then
        runbook_src="origin/main $(git -C "$REPO_DIR" rev-parse --short origin/main)"
      fi
    fi
  fi
  if [ "$runbook_src" = "working tree" ]; then
    log "WARNING: no origin/main in $REPO_DIR -- runbooks taken from its working tree"
    tar -C "$REPO_DIR" -cf - \
      --exclude='.git' \
      docs README.md SECURITY.md factory-reset.sh scripts analysis 2>/dev/null |
      tar -C "$staging/repo" -xf - 2>/dev/null || true
  else
    log "runbooks from $runbook_src"
  fi
  # Also after the fallback: the working tree holds no copy of a module.
  require_runbooks apiary-analysis
  require_runbooks apiary-backend README.md docs scripts stacks
  require_runbooks apiary-sandbox README.md docs
  # Keep only what a human reads or runs during a rebuild.
  find "$staging/repo" -type f \
    ! -name '*.md' ! -name '*.sh' ! -name '*.py' ! -name '*.yml' ! -name '*.yaml' \
    ! -name '*.service' ! -name '*.timer' ! -name '*.conf' ! -name '*.example' \
    -delete 2>/dev/null || true
  find "$staging/repo" -type d -empty -delete 2>/dev/null || true
  printf '  repo: %s files, %s\n' \
    "$(find "$staging/repo" -type f | wc -l)" \
    "$(du -sh "$staging/repo" | cut -f1)" >&2
else
  log "WARNING: REPO_DIR '$REPO_DIR' has no docs/ — runbooks NOT included in this archive"
fi

# --- manifest ---------------------------------------------------------------

cat >"$staging/MANIFEST.txt" <<EOF
APIARY essentials backup
created    $(date -u +%FT%TZ)
by         $(id -un)@$(hostname)
stamp      $stamp
status     $([ "${#missing[@]}" -eq 0 ] && echo complete || echo "INCOMPLETE -- missing: $(
  IFS=';'
  echo "${missing[*]}"
)")

This archive holds only what is needed to rebuild the stack: secrets, keys,
certificates, the Keycloak identity database, operator-edited config, small
config-bearing docker volumes, and the operator-authored Elasticsearch
documents the dashboard keeps.

It deliberately contains NO Elasticsearch bulk data, NO captured payloads or
malware, NO PCAP, NO sandbox images and NO sensor logs. A stack restored from
this archive comes back with its own identity, configuration and dashboard
state intact and with an empty event history.

Layout:
  homeserver/env/*.env        one file per Arcane/Dockge stack
  homeserver/secrets/         out-of-band secret files kept beside a stack
  homeserver/wireguard/       wg0.conf including the private key
  homeserver/owners.txt, vps/owners.txt
                              mode, owner and path of every file: the archive
                              itself doesn't keep owners. Run restore_owners
                              from repo/scripts/lib/backup-collect.sh first
  homeserver/etc-apiary/      /etc/apiary: identities, Elasticsearch users and CA, feed keys
  homeserver/backend-tls/     the backend's certificate authority and certificates
  homeserver/etc-apiary-rules-publish/
                              /etc/apiary-rules-publish without its token
  homeserver/swarm-secrets/   one file per Swarm secret, named like the secret
  homeserver/sensor-settings/ the private settings folders of the sensors, to
                              /opt/stacks/apiary/state before the sensors start;
                              sensor-settings.names is the list of them
  homeserver/installer/       install-homeserver.conf, the installer's answers file
  homeserver/technitium/      hand-maintained Technitium DNS config only (no blocklist downloads, no DNS cache)
  homeserver/technitium-stack/
                              the DNS server's compose.yml and image/Dockerfile,
                              the installer's TECHNITIUM_STACK_DIR
  homeserver/keycloak/        keycloak.sql.gz — pg_dump of the identity DB
  homeserver/es-operator-state/
                               dashboard config/users/alert acks and the rest
                               of the operator-state ledger, as mapping +
                               compressed NDJSON; its own MANIFEST.txt lists what was
                               captured. Restore with the
                               es-operator-state-backup.py that rides along
                               in repo/scripts/.
  homeserver/volumes/         small config-bearing docker volumes, those of
                              volumes.names
  homeserver/manifest/        host reference notes, not restorable state
  vps/env/vps.env             the VPS's .env
  vps/secrets/                OIDC client secrets
  vps/traefik/                dynamic.yml plus the origin certificates
  vps/wireguard/              wg0.conf including the private key
  vps/etc-apiary/, vps/swarm-secrets/
                              the same as on the homeserver
  vps/manifest/               host reference notes
  repo/docs/                  the runbooks -- start with BACKUP-ESSENTIALS.md
  repo/scripts/, repo/analysis/
                              the operational scripts those runbooks invoke
  repo/modules/apiary-analysis/
                              the analysis part: runbooks, installers and stacks,
                              at the commit repo/ pins
  repo/modules/apiary-sandbox/
                              the sandbox runbooks, at the commit repo/ pins

Swarm secrets this archive does NOT hold (no running service used them):
$(printf '  %s\n' "${secrets_not_copied[@]:-none}")

Sensor settings the archive before this one had and this one does not:
$(printf '  %s\n' "${settings_gone[@]:-none}")

Restore procedure: repo/docs/BACKUP-ESSENTIALS.md, included in this archive so
it does not depend on reaching GitHub from a half-rebuilt machine.
EOF

# --- package ----------------------------------------------------------------

if [ "$dry_run" -eq 1 ]; then
  log "dry run — collected tree:"
  (cd "$staging" && du -ah --max-depth=2 . | sort -k2) >&2
  log "archive would be $(tar -C "$staging" -cz . | wc -c | numfmt --to=iec); nothing written to any destination"
  [ "${#missing[@]}" -eq 0 ] || fail "dry run: ${#missing[@]} required item(s) missing (listed above)"
  exit 0
fi

archive="$workdir/$base.tar.gz.gpg"
tar -C "$staging" -cz . |
  gpg --batch --yes --quiet --symmetric --cipher-algo AES256 \
    --passphrase-file "$PASSPHRASE_FILE" --output "$archive"
artifact=$(basename "$archive")
chmod 600 "$archive"
(cd "$workdir" && sha256sum "$artifact" >"$artifact.sha256")

log "packaged $artifact ($(du -h "$archive" | cut -f1))"

# --- fan out ----------------------------------------------------------------
#
# The one destination is the homeserver USB disk (Xore, 2026-12-07; #4456): the
# workstation USB and the workstation-internal copy are gone. The archive is
# verified by checksum on the disk after the copy, then old generations are
# pruned. A disk that is not mounted, not writable or unreachable is a failed
# run (exit 1, #3709) -- with a single target there is nothing else to fall
# back on, so it must not look like success. The mountpoint check stays: it is
# what stops an unattended run writing into an empty directory on the
# homeserver's root filesystem when the nofail USB mount is missing.

written=0
failed=0

# A plaintext note beside the encrypted archives. The runbooks are inside the
# archive, which is exactly the wrong side of the encryption if what you have
# forgotten is how to open it. This one file is deliberately not encrypted and
# deliberately contains no secret -- just the command.
readme=$workdir/RESTORE-README.txt
cat >"$readme" <<'NOTE'
APIARY essentials backup
========================

Each apiary-essentials-<UTC stamp>.tar.gz.gpg here is a GPG symmetric
(AES256) archive holding everything needed to rebuild the APIARY stack:
every stack .env, the WireGuard private keys, the Traefik origin
certificate and key, the OIDC client secrets, a pg_dump of the Keycloak
identity database, small config-bearing docker volumes, the dashboard's
operator-authored Elasticsearch documents (config, users, alert acks,
canarytokens, the manual IP block list), and a copy of the repository's own
runbooks.

It contains NO Elasticsearch bulk data, NO captured payloads or malware, NO
PCAP and NO sandbox images. A stack restored from it comes back configured
and authenticated with an empty event history.

To open one:

    gpg -d apiary-essentials-<stamp>.tar.gz.gpg | tar xz -C /some/empty/dir

The passphrase is in the password manager. It is also on the backup host at
/etc/apiary-backup.pass, which is no help if the backup host is what died.

Then read, in this order:

    MANIFEST.txt              what this archive holds and how it is laid out
    repo/docs/BACKUP-ESSENTIALS.md   the full restore procedure
    repo/docs/STACK-REBUILD.md       stack start order and known pitfalls
    homeserver/manifest/             what the host looked like

Dashboard state (config, users, alert acknowledgements, the manual IP block
list) lives in homeserver/es-operator-state/ as compressed NDJSON. Put it back with the
tool that rides along in the archive, once honeypot-elk is up:

    python3 repo/scripts/es-operator-state-backup.py \
        --restore homeserver/es-operator-state

Add --into 'check-{index}' first if you want to rehearse it into scratch
indices before writing to the live ones.

Verify an archive before trusting it:

    sha256sum -c apiary-essentials-<stamp>.tar.gz.gpg.sha256
NOTE

# The homeserver USB was reformatted from Ventoy/exfat to a single ext4 partition
# on 2026-08-23 (label APIARY-BACKUP). ext4 keeps ownership and permission
# bits, so the destination directory is owned by the SSH user and the archive
# arrives 0600 -- neither of which the old exfat filesystem could express.
#
# It is also mounted from /etc/fstab by UUID with nofail, rather than the
# transient read-only mount it had before, which silently failed every write.
# The mountpoint check below stays anyway: nofail means a missing drive is a
# missing mount, not a boot failure, and that has to be caught here.
server_usb_mount=$(dirname "$DEST_SERVER_USB")
if ssh "${SSH_OPTS[@]}" "$HOMESERVER_SSH" "mountpoint -q '$server_usb_mount'" 2>/dev/null; then
  if ssh "${SSH_OPTS[@]}" "$HOMESERVER_SSH" "mkdir -p '$DEST_SERVER_USB'" 2>/dev/null &&
    scp "${SSH_OPTS[@]}" -q "$workdir/$artifact" "$workdir/$artifact.sha256" \
      "$readme" "$HOMESERVER_SSH:$DEST_SERVER_USB/" 2>/dev/null &&
    ssh "${SSH_OPTS[@]}" "$HOMESERVER_SSH" \
      "cd '$DEST_SERVER_USB' && sha256sum -c '$artifact.sha256' >/dev/null" 2>/dev/null; then
    # Pruning: the rule is computed here (scripts/lib/backup-retention.sh, tested in
    # tests/docs/test_4517_backup_retention.py) from the disk's own listing; only the
    # names it returns are removed, each with its .sha256. Never delete on an empty or
    # failed listing.
    if ! declare -F backup_retention_prune_list >/dev/null; then
      log "WARNING: backup-retention.sh not found -- nothing was pruned; re-run scripts/install-backup-essentials.sh"
    elif listing=$(ssh "${SSH_OPTS[@]}" "$HOMESERVER_SSH" "ls -1 '$DEST_SERVER_USB'" 2>/dev/null) &&
      printf '%s\n' "$listing" | grep -qxF -- "$artifact"; then
      printf '%s\n' "$listing" | backup_retention_prune_list "$RETENTION" "$RETENTION_MONTHS" |
        while IFS= read -r old; do
          case $old in apiary-essentials-*.tar.gz.gpg) ;; *) continue ;; esac
          ssh "${SSH_OPTS[@]}" "$HOMESERVER_SSH" "cd '$DEST_SERVER_USB' && rm -f -- '$old' '$old.sha256'" 2>/dev/null || true
          log "pruned $old"
        done
    fi
    log "wrote server USB: $HOMESERVER_SSH:$DEST_SERVER_USB/$artifact"
    # What the next run compares with. Names of folders, nothing from inside them.
    if [ -s "$settings_list" ]; then
      mkdir -p "$(dirname "$settings_known")" && cp -- "$settings_list" "$settings_known" ||
        log "WARNING: $settings_known could not be written"
    fi
    written=$((written + 1))
  else
    log "WARNING: server USB copy failed — skipping"
    failed=$((failed + 1))
    ssh "${SSH_OPTS[@]}" "$HOMESERVER_SSH" \
      "rm -f '$DEST_SERVER_USB/$artifact' '$DEST_SERVER_USB/$artifact.sha256'" 2>/dev/null || true
  fi
else
  log "WARNING: $server_usb_mount is not mounted on $HOMESERVER_SSH — skipping"
  failed=$((failed + 1))
fi

[ "$written" -gt 0 ] || fail "the homeserver USB disk could not be written — nothing was backed up"

log "done — $artifact stored on $HOMESERVER_SSH:$DEST_SERVER_USB"

status=0
if [ "$failed" -gt 0 ]; then
  log "ERROR: $failed destination(s) FAILED -- $artifact is NOT on the homeserver USB disk (see WARNING lines above)"
  status=1
fi
if [ "${#missing[@]}" -gt 0 ]; then
  log "ERROR: archive is INCOMPLETE -- ${#missing[@]} required item(s) missing (see ERROR lines above)"
  status=1
fi
if [ "$installed_stale" -eq 1 ]; then
  log "WARNING: this run used a STALE installed copy of the script (see above); re-run scripts/install-backup-essentials.sh"
fi
exit "$status"
