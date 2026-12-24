#!/usr/bin/env bash
# Install fail2ban for the SSH daemon of this host, plus (SSH_RATE set) a
# connection limit and (SIGNIN_KEYS set) the watch for unexpected sign-ins.
#
#   sudo ops/ssh/install-guard.sh
#
# Settings: /etc/apiary/ssh-policy.env. Rules live in nftables tables of their
# own on the input hook, for the port sshd listens on. firewalld and Docker keep
# theirs, nothing is reloaded, and a published container port is not affected.
set -euo pipefail
trap 'echo "install-guard.sh stopped in line $LINENO: the guard is NOT complete" >&2' ERR

[[ ${EUID} -eq 0 ]] || {
  echo "run as root" >&2
  exit 1
}
here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
systemd=/etc/systemd/system
BAN_RETRIES='' BAN_WINDOW='' BAN_TIME='' BAN_GROWS=false BAN_MAX='' BAN_MODE=normal
SSH_RATE='' SIGNIN_KEYS='' TRUSTED=''
# shellcheck source=/dev/null
. /etc/apiary/ssh-policy.env
[[ -n $TRUSTED ]] || {
  echo "TRUSTED is empty: the own hosts could be banned" >&2
  exit 1
}
[[ -n $BAN_RETRIES && -n $BAN_WINDOW && -n $BAN_TIME && -n $BAN_MAX ]] || {
  echo "BAN_RETRIES, BAN_WINDOW, BAN_TIME and BAN_MAX must be set in ssh-policy.env" >&2
  exit 1
}
# awk reads to the end: closing the pipe early would end sshd with an error.
port=$(sshd -T | awk '$1 == "port" && !p {p = $2} END {print p}')

rpm -q fail2ban-server >/dev/null || dnf -y -q install fail2ban-server
install -D -m 0755 "$here/apiary-ssh-guard" /usr/local/libexec/apiary-ssh-guard
cat >/etc/fail2ban/fail2ban.local <<EOF
# Written by ops/ssh/install-guard.sh. Growing bans need the old ones on record.
[Definition]
dbpurgeage = 60d
EOF
cat >/etc/fail2ban/jail.local <<EOF
# Written by ops/ssh/install-guard.sh; settings in /etc/apiary/ssh-policy.env.
# Lift a ban: fail2ban-client set sshd unbanip ADDRESS (all: unban --all)
[DEFAULT]
banaction = nftables[type=multiport, blocktype=drop]
banaction_allports = nftables[type=allports, blocktype=drop]
ignoreself = true
ignoreip = ${TRUSTED//,/ }

[sshd]
enabled = true
backend = systemd
port = $port
mode = $BAN_MODE
maxretry = $BAN_RETRIES
findtime = $BAN_WINDOW
bantime = $BAN_TIME
bantime.increment = $BAN_GROWS
bantime.maxtime = $BAN_MAX
EOF
restorecon -R /etc/fail2ban /usr/local/libexec/apiary-ssh-guard
fail2ban-client -t

units=(fail2ban.service)
if [[ -n $SSH_RATE ]]; then
  install -m 0644 "$here"/units/apiary-ssh-rate.{service,timer} "$systemd/"
  units+=(apiary-ssh-rate.service apiary-ssh-rate.timer)
fi
if [[ -n $SIGNIN_KEYS ]]; then
  install -m 0644 "$here"/units/apiary-ssh-signins.{service,timer} "$systemd/"
  units+=(apiary-ssh-signins.timer)
fi
systemctl daemon-reload
systemctl enable "${units[@]}"
# Before fail2ban starts: it reads the own addresses from a file, and it goes
# through the journal of the whole BAN_WINDOW at once.
[[ -z $SSH_RATE ]] || /usr/local/libexec/apiary-ssh-guard rate
systemctl restart "${units[@]}"
for _ in 1 2 3 4 5 6 7 8 9 10; do
  fail2ban-client status sshd 2>/dev/null && exit 0
  sleep 1
done
echo "the sshd jail did not start" >&2
exit 1
