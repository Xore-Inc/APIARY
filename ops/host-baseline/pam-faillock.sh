#!/usr/bin/env bash
# Switch the lockout rule on where no authselect profile manages the PAM files:
# add the three pam_faillock lines that `authselect enable-feature
# with-faillock` would add, to system-auth and password-auth. Run by
# install.sh. Anything it does not recognise, it leaves alone and says so.
#
#   ops/host-baseline/pam-faillock.sh [PAM_DIR]      default /etc/pam.d
#
# Root stays usable: root is never locked (refused below if the rule says
# otherwise), and an SSH key sign-in does not pass the password lines.
# Way back: the *.before-apiary copy beside each file.
set -euo pipefail

pam=${1:-/etc/pam.d}
conf=${APIARY_FAILLOCK_CONF:-/etc/security/faillock.conf}
module=${APIARY_FAILLOCK_MODULE:-/usr/lib64/security/pam_faillock.so}
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
# shellcheck source=scripts/lib/announce.sh
. "$here/../../scripts/lib/announce.sh"

stop() {
  echo "lockout not switched on: $*" >&2
  exit 1
}

# A missing module in a `required` line refuses every sign-in, root included.
[[ -f $module ]] || stop "$module is missing"
! grep -qE '^[[:space:]]*(even_deny_root|root_unlock_time)' "$conf" 2>/dev/null ||
  stop "$conf would lock root too"

new=()
trap 'rm -f "${new[@]}"' EXIT
changed=()
for name in system-auth password-auth; do
  file=$pam/$name
  [[ -f $file && ! -L $file ]] || stop "$file is not a plain file"
  # Only the three live lines count as done; a comment does not.
  live=$(awk '!/pam_faillock\.so/ { next }
    $1 == "auth" && /preauth/ { p = 1 }
    $1 == "auth" && /authfail/ { f = 1 }
    $1 == "account" { a = 1 }
    END { print p + f + a }' "$file")
  [[ $live != 3 ]] || continue
  [[ $live == 0 ]] || stop "$file has only some of the pam_faillock lines"
  tmp=$(mktemp "$pam/.$name.XXXXXX")
  new+=("$tmp")
  # pam_unix `sufficient` has to be followed by pam_deny: another sign-in
  # method after it would be counted as a failure before it was tried.
  awk '
    $1 == "auth" {
      if (after_unix) { if ($2 != "required" || $3 != "pam_deny.so") bad = 1
        else { print "auth        required      pam_faillock.so authfail"; auth++ }
        after_unix = 0 }
      if ($2 == "sufficient" && $3 == "pam_unix.so") {
        print "auth        required      pam_faillock.so preauth silent"; after_unix = 1 }
    }
    $1 == "account" && $2 == "required" && $3 == "pam_unix.so" {
      print "account     required      pam_faillock.so"; account++ }
    { print }
    END { exit !(auth == 1 && account == 1 && !bad) }
  ' "$file" >"$tmp" || stop "$file does not look like the package's file"
  chmod --reference="$file" "$tmp"
  chown --reference="$file" "$tmp"
  changed+=("$name" "$tmp")
done

# Only now, with both files understood, is anything replaced.
for ((i = 0; i < ${#changed[@]}; i += 2)); do
  file=$pam/${changed[i]}
  tmp=${changed[i + 1]}
  if [[ ! -e $file.before-apiary ]]; then
    announce "$file.before-apiary" --backup-of "$file"
    cp -p "$file" "$file.before-apiary"
  fi
  announce "$file" --from "$tmp" --mode "$(stat -c %a "$file")"
  mv -f "$tmp" "$file"
  ! command -v restorecon >/dev/null || restorecon "$file"
  echo "lockout switched on in $file (before: $file.before-apiary)"
done
