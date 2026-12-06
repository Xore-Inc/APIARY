#!/bin/sh
# realism-boot.sh: runs once per realism boot of the Debian ARM image (#4182),
# with the guest clock set back by the build (libvirt/QEMU -rtc base). Stage 1
# (the persona's install day) dates the installation's files and logs to that
# day; stage 2 (yesterday) is an ordinary day of use. Both leave journal, wtmp
# and cron entries at their own dates. Then the guest powers off.
set -u
stage=$(cat /var/lib/realism/stage 2>/dev/null || echo 2)
installed=$(cat /var/lib/realism/installed 2>/dev/null || date -u +%FT%TZ)
user=$(cat /var/lib/realism/user 2>/dev/null || echo "")
log() { logger -t realism "$*"; }
if [ "$stage" = 1 ]; then
  # Everything the installer wrote "in the future" (the real build day) goes back to the install day.
  find /etc /usr /opt /boot /srv /var/lib/dpkg /var/cache/debconf /var/log/installer -xdev -newermt "$installed" \
    -exec touch -h -d "$installed" {} + 2>/dev/null
  d=$(date -u -d "$installed" '+%Y-%m-%d')
  sed -i -E "s/^[0-9]{4}-[0-9]{2}-[0-9]{2} ([0-9:]{8})/$d \1/" /var/log/dpkg.log 2>/dev/null
  sed -i -E "s/^(Start-Date|End-Date): [0-9-]+  /\1: $d  /" /var/log/apt/history.log 2>/dev/null
fi
[ -f /usr/local/share/ca-certificates/apiary-sandbox-interception.crt ] && update-ca-certificates >/dev/null 2>&1
if [ -n "$user" ] && getent group crontab >/dev/null; then
  chgrp crontab "/var/spool/cron/crontabs/$user" 2>/dev/null
  chmod 0600 "/var/spool/cron/crontabs/$user" 2>/dev/null
fi
log "stage $stage: $(uptime)"
systemctl start nginx 2>/dev/null; sleep 20
su - "$user" -c 'ls -la ~ >/dev/null; uptime >/dev/null' 2>/dev/null
logrotate -f /etc/logrotate.conf 2>/dev/null
sleep 20
systemctl poweroff
