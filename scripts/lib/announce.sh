# shellcheck shell=bash
# announce.sh: an installer says what it is about to write, so the file check
# takes it as planned (#5178). Sourced by the installers. Announce first, then
# write. Without the check on the host, or with an older one, nothing changes:
# the write is reported as before.

announce() { # announce PATH --from FILE --mode M | --link TARGET | --dir --mode M | --backup-of FILE
  local guard=/usr/local/libexec/apiary-host-guard
  [[ ! -x $guard ]] || "$guard" announce "$@" >/dev/null 2>&1 ||
    echo "note: not announced to the file check: $1" >&2
}

put() { # put MODE SOURCE PATH: install it, owned by root
  announce "$3" --from "$2" --mode "$1"
  install -m "$1" -o root -g root "$2" "$3"
}

put_dir() { # put_dir MODE PATH
  announce "$2" --dir --mode "$1"
  install -d -m "$1" -o root -g root "$2"
}

announce_enable() { # announce_enable UNIT...: the links `systemctl enable` will make
  local unit target
  for unit; do
    # shellcheck disable=SC2013 # WantedBy takes several words
    for target in $(sed -n 's/^WantedBy=//p' "/etc/systemd/system/$unit" 2>/dev/null); do
      announce "/etc/systemd/system/$target.wants/$unit" --link "/etc/systemd/system/$unit"
    done
  done
}
