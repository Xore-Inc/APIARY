#!/usr/bin/env bash
# realism-boot.sh: one offline "use" of the Linux desktop golden image (#4182).
#
# Runs as root from a oneshot unit during the build's realism boots only
# (build-desktop-image.sh boots the image without a NIC, its clock set back to
# the day the boot stands for); the unit, this script and the persona data are
# removed from the image afterwards. Stage "first" is the persona's first
# login weeks ago: the desktop session, LibreOffice, Firefox, Chrome and
# Thunderbird each start once in the real session and create their own
# profiles the way they do for a person. Stage "recent" is yesterday: the
# generated browser history, cookies, mail, documents, recent files and shell
# history go into those profiles and the home directory, with the persona's
# timestamps, and a few documents are opened. Each stage powers the guest off.
set -uo pipefail

data=/var/lib/realism
stage=$(cat "$data/stage" 2>/dev/null || echo first)
log="$data/realism-$stage.log"
exec >>"$log" 2>&1
echo "realism stage $stage at $(date -u +%FT%TZ)"
user=$(jq -r .user.username "$data/persona.json")
uid=$(id -u "$user")
home=$(getent passwd "$user" | cut -d: -f6)

# The persona's X session (lightdm autologin).
for _ in $(seq 1 120); do
  pgrep -u "$uid" -x xfce4-session >/dev/null && [[ -S /tmp/.X11-unix/X0 ]] && break
  sleep 1
done
pgrep -u "$uid" -x xfce4-session >/dev/null || echo "WARN: no xfce4-session after 120 s"
sleep 15

as_user() {
  setpriv --reuid="$uid" --regid="$uid" --init-groups \
    env HOME="$home" USER="$user" LOGNAME="$user" DISPLAY=:0 XAUTHORITY="$home/.Xauthority" \
    XDG_RUNTIME_DIR="/run/user/$uid" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$uid/bus" "$@"
}

# Start an application in the session, give it time, close it gently.
use_app() {
  local seconds=$1 pattern=$2
  shift 2
  as_user "$@" >/dev/null 2>&1 &
  sleep "$seconds"
  pkill -TERM -u "$uid" -f "$pattern" 2>/dev/null
  sleep 4
  pkill -KILL -u "$uid" -f "$pattern" 2>/dev/null
  sleep 1
}

stamp() { # path iso-mtime iso-atime
  touch -m -d "$2" -- "$1" 2>/dev/null
  touch -a -d "$3" -- "$1" 2>/dev/null
}

if [[ $stage == first ]]; then
  use_app 25 /usr/lib/libreoffice libreoffice --writer
  # Firefox's first start asks to accept its terms; a person clicks Continue.
  as_user firefox about:blank >/dev/null 2>&1 &
  sleep 20
  as_user xdotool search --sync --onlyvisible --class firefox windowactivate --sync key --clearmodifiers Return 2>/dev/null
  sleep 10
  pkill -TERM -u "$uid" -f /usr/lib/firefox 2>/dev/null
  sleep 4
  pkill -KILL -u "$uid" -f /usr/lib/firefox 2>/dev/null
  use_app 30 /opt/google/chrome google-chrome --no-first-run --no-default-browser-check about:blank
  use_app 30 /opt/thunderbird /opt/thunderbird/thunderbird
  as_user xdg-user-dirs-update
  echo "first stage done"
else
  # Home directory files with the persona's times.
  cp -a "$data/payload/." "$home/"
  chown -R "$user:$user" "$home"
  jq -r '.[] | [.path, .modified, .accessed] | @tsv' "$data/payload-manifest.json" |
    while IFS=$'\t' read -r rel mod acc; do stamp "$home/$rel" "$mod" "$acc"; done
  install -m 0600 -o "$user" -g "$user" "$data/home/.bash_history" "$home/.bash_history"
  install -d -m 0700 -o "$user" -g "$user" "$home/.local/share" "$home/.config/gtk-3.0" "$home/.ssh"
  install -m 0600 -o "$user" -g "$user" "$data/home/recently-used.xbel" "$home/.local/share/recently-used.xbel"
  install -m 0644 -o "$user" -g "$user" "$data/home/gtk-bookmarks" "$home/.config/gtk-3.0/bookmarks"
  install -m 0644 -o "$user" -g "$user" "$data/home/known_hosts" "$home/.ssh/known_hosts"

  # Firefox: the profile Firefox made for this install (installs.ini), our
  # databases. Current Firefox and Thunderbird keep their profiles under
  # ~/.config (XDG); older ones under ~/.mozilla/firefox and ~/.thunderbird.
  ff_root=$home/.config/mozilla/firefox
  [[ -f $ff_root/installs.ini ]] || ff_root=$home/.mozilla/firefox
  # installs.ini: one [<install hash>] section per installation, Default= its profile.
  ff_profile=$(awk -F= '$1=="Default"{print $2; exit}' "$ff_root/installs.ini" 2>/dev/null)
  if [[ -n $ff_profile && -d $ff_root/$ff_profile ]]; then
    d="$ff_root/$ff_profile"
    rm -f "$d"/places.sqlite* "$d"/cookies.sqlite* "$d"/formhistory.sqlite* "$d"/favicons.sqlite*
    install -m 0644 -o "$user" -g "$user" "$data/browser/firefox/places.sqlite" "$data/browser/firefox/cookies.sqlite" \
      "$data/browser/firefox/formhistory.sqlite" "$d/"
    install -m 0644 -o "$user" -g "$user" "$data/browser/firefox/prefs.js" "$d/user.js"
    echo "firefox profile $ff_profile filled"
  else
    echo "WARN: no Firefox profile found"
  fi
  # Chrome: Default profile.
  cd_="$home/.config/google-chrome/Default"
  [[ -d $home/.config/google-chrome ]] && install -d -m 0700 -o "$user" -g "$user" "$cd_"
  [[ -f $cd_/Preferences ]] || install -m 0600 -o "$user" -g "$user" "$data/browser/chrome/Preferences" "$cd_/Preferences"
  if [[ -d $cd_ ]]; then
    rm -f "$cd_"/History "$cd_"/History-journal
    install -m 0600 -o "$user" -g "$user" "$data/browser/chrome/History" "$data/browser/chrome/Bookmarks" "$cd_/"
    touch "$home/.config/google-chrome/First Run"
    chown "$user:$user" "$home/.config/google-chrome/First Run"
    echo "chrome profile filled"
  else
    echo "WARN: no Chrome profile found"
  fi
  # Thunderbird: the persona's mail in Local Folders, an account that names it.
  tb_root=$home/.config/thunderbird
  [[ -f $tb_root/installs.ini ]] || tb_root=$home/.thunderbird
  tb_profile=$(awk -F= '$1=="Default"{print $2; exit}' "$tb_root/installs.ini" 2>/dev/null)
  if [[ -n $tb_profile && -d $tb_root/$tb_profile ]]; then
    d="$tb_root/$tb_profile"
    install -d -o "$user" -g "$user" "$d/Mail/Local Folders"
    install -m 0600 -o "$user" -g "$user" "$data/mail/Inbox" "$d/Mail/Local Folders/Inbox"
    name=$(jq -r .user.display_name "$data/persona.json")
    email=$(jq -r .user.email "$data/persona.json")
    dom=$(jq -r .organisation.domain "$data/persona.json")
    cat >"$d/user.js" <<EOF
user_pref("mail.accountmanager.accounts", "account2,account1");
user_pref("mail.accountmanager.defaultaccount", "account2");
user_pref("mail.accountmanager.localfoldersserver", "server1");
user_pref("mail.account.account1.server", "server1");
user_pref("mail.account.account2.identities", "id1");
user_pref("mail.account.account2.server", "server2");
user_pref("mail.identity.id1.fullName", "$name");
user_pref("mail.identity.id1.useremail", "$email");
user_pref("mail.identity.id1.smtpServer", "smtp1");
user_pref("mail.server.server1.directory-rel", "[ProfD]Mail/Local Folders");
user_pref("mail.server.server1.hostname", "Local Folders");
user_pref("mail.server.server1.name", "Local Folders");
user_pref("mail.server.server1.type", "none");
user_pref("mail.server.server1.userName", "nobody");
user_pref("mail.server.server2.hostname", "imap.$dom");
user_pref("mail.server.server2.name", "$email");
user_pref("mail.server.server2.port", 993);
user_pref("mail.server.server2.socketType", 3);
user_pref("mail.server.server2.type", "imap");
user_pref("mail.server.server2.userName", "$email");
user_pref("mail.server.server2.directory-rel", "[ProfD]ImapMail/imap.$dom");
user_pref("mail.smtpserver.smtp1.hostname", "smtp.$dom");
user_pref("mail.smtpserver.smtp1.port", 587);
user_pref("mail.smtpserver.smtp1.username", "$email");
user_pref("mail.smtpservers", "smtp1");
user_pref("mail.provider.suppress_dialog_on_startup", true);
user_pref("mailnews.start_page.enabled", false);
user_pref("mail.shell.checkDefaultClient", false);
EOF
    chown "$user:$user" "$d/user.js"
    echo "thunderbird profile $tb_profile filled"
  else
    echo "WARN: no Thunderbird profile found"
  fi
  # The apps were closed by signal, not by the user: no crash/restore prompts.
  [[ -n ${ff_profile:-} ]] && rm -rf "$ff_root/$ff_profile/sessionstore-backups" "$ff_root/$ff_profile/sessionstore.jsonlz4"
  # A working afternoon: a few documents and a PDF opened in their apps.
  jq -r '.recent_documents[]' "$data/persona.json" | head -n 4 | while IFS= read -r rel; do
    case $rel in
      *.pdf) use_app 12 evince evince "$home/$rel" ;;
      *.txt | *.csv) use_app 8 mousepad mousepad "$home/$rel" ;;
      *) use_app 18 /usr/lib/libreoffice libreoffice "$home/$rel" ;;
    esac
  done
  # Opening documents rewrote the recent list; the persona's comes last.
  install -m 0600 -o "$user" -g "$user" "$data/home/recently-used.xbel" "$home/.local/share/recently-used.xbel"
  install -m 0600 -o "$user" -g "$user" "$data/home/.bash_history" "$home/.bash_history"
  echo "recent stage done"
fi
sync
systemctl poweroff
