#!/bin/sh
set -eu
directory=${1:?usage: verify-backup.sh /opt/backups/honeypot/TIMESTAMP}
cd "$directory"
if [ -e INCOMPLETE ]; then
  echo "backup INCOMPLETE: $directory -- the run did not finish, or a part of it failed (journalctl -u backup-honeypot)" >&2
  exit 1
fi
sha256sum -c SHA256SUMS
gzip -t stack-config-state.tar.gz
[ ! -f keycloak.sql.gz ] || gzip -t keycloak.sql.gz
for archive in volumes/*.tar.gz; do
  [ -e "$archive" ] || continue
  gzip -t "$archive"
done
# The Elasticsearch snapshot assertion that used to live here is gone with the
# snapshot itself -- backup-honeypot.sh no longer captures ES bulk data. See
# that script's header for why. The operator-authored ES documents it does
# export (es-operator-state/) are covered by the SHA256SUMS check above, which
# picks up whatever is present in that directory.
if [ -f COMPLETE ]; then
  echo "backup verified: $directory"
else
  echo "backup verified: $directory (made before the completion marker: completeness not recorded)"
fi
