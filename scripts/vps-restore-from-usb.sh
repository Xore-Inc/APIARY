#!/usr/bin/env bash
# vps-restore-from-usb.sh (#4517): fetch the VPS's .env and Traefik origin certificate
# out of the newest essentials archive on the homeserver's backup USB disk, over the
# WireGuard tunnel, and decrypt them on this host.
#
# Why: the VPS reinstall used to scp vps/.env and the certificates from a staged folder
# on a "backup host" (BACKUP_HOST_PATH). That host and that folder are gone (#4495);
# the only copy that survives is the daily archive on the homeserver USB disk
# (docs/BACKUP-ESSENTIALS.md), the same one install-homeserver.sh restores from. The
# passphrase never leaves this host: the encrypted archive is copied here and opened
# here, with the passphrase from a 0600 file.
#
# Usage:
#   vps-restore-from-usb.sh --host <homeserver wg addr> [--user U] [--key FILE] [--port N]
#                           [--archive-dir DIR] [--passphrase-file FILE]
#                           (--out DIR | --dry-run)
#   --out DIR   write DIR/vps.env, DIR/origin.pem, DIR/origin-key.pem (mode 0600/0644/0600)
#   --dry-run   do everything into a private temp dir, check the files, print a summary
#               (names, sizes, certificate subject/expiry, no secret values), wipe it
#
# Exit codes: 0 ok, 3 nothing to restore from (homeserver unreachable or no archive),
#             1 an archive was found but could not be verified/opened/validated.
set -euo pipefail

host="" user="" key="" port=22
archive_dir=/mnt/usb-recovery/apiary-backups
passphrase_file=/etc/apiary-backup.pass
out="" dry_run=0

while [ $# -gt 0 ]; do
  case "$1" in
    --host)
      host="$2"; shift 2
      ;;
    --user)
      user="$2"; shift 2
      ;;
    --key)
      key="$2"; shift 2
      ;;
    --port)
      port="$2"; shift 2
      ;;
    --archive-dir)
      archive_dir="$2"; shift 2
      ;;
    --passphrase-file)
      passphrase_file="$2"; shift 2
      ;;
    --out)
      out="$2"; shift 2
      ;;
    --dry-run)
      dry_run=1; shift
      ;;
    -h | --help)
      awk 'NR==1{next} /^set -euo/{exit} {print}' "$0"; exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2; exit 2
      ;;
  esac
done
[ -n "$host" ] || {
  echo "--host is required" >&2; exit 2
}
if [ "$dry_run" -eq 0 ] && [ -z "$out" ]; then
  echo "--out DIR or --dry-run is required" >&2; exit 2
fi

target=$host
[ -z "$user" ] || target="$user@$host"
ssh_opts=(-o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 -p "$port")
scp_opts=(-o BatchMode=yes -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 -P "$port")
if [ -n "$key" ]; then
  ssh_opts+=(-i "$key" -o IdentitiesOnly=yes)
  scp_opts+=(-i "$key" -o IdentitiesOnly=yes)
fi

umask 077
work=$(mktemp -d "${TMPDIR:-/tmp}/vps-restore.XXXXXX")
trap 'rm -rf "$work"' EXIT
stage=$work/stage
mkdir -p "$stage"

# The names carry a UTC stamp, so the lexical maximum is the newest.
newest=$(ssh "${ssh_opts[@]}" "$target" "ls -1 '$archive_dir'" 2>/dev/null |
  grep -E '^apiary-essentials-[0-9]{8}T[0-9]{6}Z\.tar\.gz\.gpg$' | sort | tail -n 1) || newest=""
if [ -z "$newest" ]; then
  echo "no essentials archive reachable at $target:$archive_dir" >&2
  exit 3
fi
echo "newest archive: $newest"

[ -r "$passphrase_file" ] || {
  echo "passphrase file not readable: $passphrase_file (place the backup passphrase there, mode 0600)" >&2
  exit 1
}

scp "${scp_opts[@]}" -q "$target:$archive_dir/$newest" "$target:$archive_dir/$newest.sha256" "$work/" ||
  {
    echo "could not copy $newest from $target" >&2; exit 1
  }
(cd "$work" && sha256sum -c --quiet "$newest.sha256") || {
  echo "checksum mismatch for $newest" >&2; exit 1
}

gpg --batch --pinentry-mode loopback --passphrase-file "$passphrase_file" -d "$work/$newest" 2>/dev/null |
  tar -xz -C "$stage" ./vps/env/vps.env ./vps/traefik/certs/origin.pem ./vps/traefik/certs/origin-key.pem ||
  {
    echo "could not decrypt/extract the VPS files from $newest" >&2; exit 1
  }

env_f=$stage/vps/env/vps.env
crt=$stage/vps/traefik/certs/origin.pem
keyf=$stage/vps/traefik/certs/origin-key.pem

# Validation: present, non-empty, shaped right. No secret value is ever printed.
[ -s "$env_f" ] || {
  echo "vps.env is missing or empty in $newest" >&2; exit 1
}
if grep -q 'CHANGE_ME' "$env_f"; then
  echo "vps.env still carries CHANGE_ME placeholders" >&2; exit 1
fi
grep -q '^-----BEGIN CERTIFICATE-----' "$crt" || {
  echo "origin.pem is not a certificate" >&2; exit 1
}
grep -q 'PRIVATE KEY-----' "$keyf" || {
  echo "origin-key.pem is not a private key" >&2; exit 1
}
cert_info=""
if command -v openssl >/dev/null 2>&1; then
  openssl x509 -in "$crt" -noout >/dev/null 2>&1 || {
    echo "origin.pem does not parse as an X.509 certificate" >&2; exit 1
  }
  cert_info=$(openssl x509 -in "$crt" -noout -enddate 2>/dev/null | sed 's/^/  /')
  # The key must belong to the certificate.
  pub_c=$(openssl x509 -in "$crt" -noout -pubkey 2>/dev/null | sha256sum | cut -d' ' -f1)
  pub_k=$(openssl pkey -in "$keyf" -pubout 2>/dev/null | sha256sum | cut -d' ' -f1)
  [ "$pub_c" = "$pub_k" ] || {
    echo "origin-key.pem does not match origin.pem" >&2; exit 1
  }
fi

echo "vps.env: $(wc -l <"$env_f") lines, $(wc -c <"$env_f") bytes"
echo "origin.pem: certificate OK"
[ -z "$cert_info" ] || echo "$cert_info"
echo "origin-key.pem: private key present, matches the certificate"

if [ "$dry_run" -eq 1 ]; then
  echo "dry run: nothing installed; temp dir wiped on exit"
  exit 0
fi

install -d -m 0700 "$out"
install -m 0600 "$env_f" "$out/vps.env"
install -m 0644 "$crt" "$out/origin.pem"
install -m 0600 "$keyf" "$out/origin-key.pem"
echo "wrote $out/{vps.env,origin.pem,origin-key.pem} from $newest"
