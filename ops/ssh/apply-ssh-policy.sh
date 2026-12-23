#!/usr/bin/env bash
# Write the SSH daemon policy of this host and arm an automatic way back.
#
#   apply-ssh-policy.sh render             print the drop-in, change nothing
#   apply-ssh-policy.sh apply [MINUTES]    write it, reload sshd, restore the old
#                                          state after MINUTES (15) unless confirmed
#   apply-ssh-policy.sh confirm            keep the new state (after testing NEW
#                                          connections on every key path)
#   apply-ssh-policy.sh rollback           restore the state before the last apply
#
# Addresses and accounts come from /etc/apiary/ssh-policy.env (private,
# example: ops/ssh/hosts/ssh-policy.env.example). ops/ssh/README.md.
set -euo pipefail

conf=${APIARY_SSH_POLICY:-/etc/apiary/ssh-policy.env}
dropin=/etc/ssh/sshd_config.d/00-apiary-policy.conf
state=/var/lib/apiary-ssh-policy
unit=apiary-ssh-policy-rollback
self=/usr/local/libexec/apiary-ssh-policy

die() {
  echo "$*" >&2
  exit 1
}

load() {
  [[ -r $conf ]] || die "missing $conf"
  PASSWORD_USER='' PASSWORD_FROM='' TRUSTED='' TCP_FORWARD_USERS=''
  LOGIN_GRACE=30 MAX_AUTH_TRIES=4 PENALTY_MAX=''
  # shellcheck source=/dev/null
  . "$conf"
  [[ -n $TRUSTED ]] || die "TRUSTED is empty: the own hosts would not be exempt from penalties"
  [[ -z $PASSWORD_USER || -n $PASSWORD_FROM ]] || die "PASSWORD_USER needs PASSWORD_FROM"
}

render() {
  cat <<EOF
# Written by ops/ssh/apply-ssh-policy.sh; settings in $conf.
# 00-: sshd keeps the first value it reads.
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
GSSAPIAuthentication no
PermitRootLogin prohibit-password
X11Forwarding no
AllowAgentForwarding no
AllowTcpForwarding no
MaxAuthTries $MAX_AUTH_TRIES
LoginGraceTime $LOGIN_GRACE
# The password range is slowed down by fail2ban alone: one pause, one way to
# lift it. sshd's own penalties would come on top and nobody can clear them.
PerSourcePenaltyExemptList $TRUSTED${PASSWORD_FROM:+,$PASSWORD_FROM}
EOF
  if [[ -n $PENALTY_MAX ]]; then
    printf '# Our own changing address cannot be exempt here, so keep it short.\n'
    printf 'PerSourcePenalties max:%s\n' "$PENALTY_MAX"
  fi
  # sshd uses the first matching value, so the narrow block comes first.
  if [[ -n $PASSWORD_USER ]]; then
    cat <<EOF

# Room for a client that offers several keys before it asks for the password.
Match User $PASSWORD_USER Address $PASSWORD_FROM
    PasswordAuthentication yes
    MaxAuthTries 10
EOF
  fi
  if [[ -n $TCP_FORWARD_USERS ]]; then
    printf '\nMatch User %s\n    AllowTcpForwarding yes\n' "$TCP_FORWARD_USERS"
  fi
  printf '\nMatch all\n'
}

reload() {
  sshd -t || return 1
  systemctl reload sshd
}

restore() {
  [[ -d $state/before ]] || die "nothing to restore"
  if [[ -e $state/before/dropin ]]; then
    install -m 0600 "$state/before/dropin" "$dropin"
    restorecon "$dropin"
  else
    rm -f "$dropin"
  fi
  reload
  logger -t apiary-ssh-policy "previous SSH policy restored"
}

[[ ${EUID} -eq 0 || ${1:-} == render ]] || die "run as root"
case ${1:-} in
  render)
    load
    render
    ;;
  apply)
    minutes=${2:-15}
    [[ $minutes =~ ^[0-9]+$ ]] || die "MINUTES must be a number"
    load
    systemctl is-active --quiet "$unit.timer" && die "a rollback timer is still armed: confirm or rollback first"
    new=$(mktemp)
    trap 'rm -f "$new"' EXIT
    render >"$new"
    # The timer runs this script, and systemd may not run one under /home.
    [[ $(readlink -f "$0") == "$self" ]] || install -D -m 0755 "$0" "$self"
    restorecon "$self"
    install -d -m 0700 "$state" "$state/before"
    rm -f "$state/before/dropin"
    [[ ! -e $dropin ]] || cp -p "$dropin" "$state/before/dropin"
    systemd-run --quiet --unit "$unit" --on-active="${minutes}min" \
      --timer-property=AccuracySec=1s "$self" rollback-now
    systemctl is-active --quiet "$unit.timer" || die "the rollback timer did not start: nothing changed"
    install -m 0600 "$new" "$dropin"
    restorecon "$dropin"
    if ! reload; then
      restore
      systemctl stop "$unit.timer"
      die "sshd refused the new policy: previous state restored"
    fi
    echo "applied; the previous state returns in $minutes minutes unless you run: $self confirm"
    ;;
  confirm)
    systemctl is-active --quiet "$unit.timer" || die "no rollback timer is armed"
    systemctl stop "$unit.timer"
    echo "kept"
    ;;
  rollback)
    systemctl stop "$unit.timer" 2>/dev/null || true
    restore
    ;;
  rollback-now) restore ;;
  *)
    sed -n '2,14p' "$0" >&2
    exit 2
    ;;
esac
