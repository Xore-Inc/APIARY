#!/usr/bin/env bash
# fetch-offline-cache.sh: download and verify everything win11-sandbox.pkr.hcl
# installs into the guest, into a root-only offline cache on the build host
# (#3018, #4182). The build VM itself has no internet (restrict=on), exactly
# like the CAPE build (docs/sandbox/cape/golden-image-rebuild.md); this
# script is the only place anything is downloaded, and only from the
# vendors' own distribution hosts.
#
# Every file is checked before it is accepted:
#   * a vendor-published hash (Mozilla SHA512SUMS, .NET release metadata,
#     GitHub release digests, the sysmon-config pin in 04-tools.ps1), and
#   * a vendor signature where one exists (OpenPGP for Mozilla, The Document
#     Foundation; Authenticode for the Windows installers, checked with
#     Get-AuthenticodeSignature inside the guest by 05-offline-software.ps1
#     before anything is installed).
# A file with neither a published hash nor a valid signature from the
# expected signer is refused.
#
# Output: $CACHE/<file> (flat), $CACHE/provenance.tsv (url, size, sha256,
# verification), $CACHE/../offline.iso (what the build attaches as a CD:
# much faster than WinRM uploads for ~1.5 GB).
#
# Usage: sudo fetch-offline-cache.sh [BUILD_ROOT]   (default /var/lib/apiary-winsbx-build)
# Versions are pinned below; bump them deliberately and re-run.
set -euo pipefail

[[ ${EUID} -eq 0 ]] || {
  echo "run as root" >&2; exit 1
}
build_root="${1:-/var/lib/apiary-winsbx-build}"
cache="$build_root/offline"
work="$build_root/fetch"
install -d -m 0700 "$cache" "$work"
umask 077

FIREFOX_ESR="153.8.0esr"
LIBREOFFICE="26.2.7"
SEVENZIP_TAG="26.06"
SEVENZIP_FILE="7z2606-x64.msi"
ACROBAT="2600322110"
DOTNET10="10.0.15"
DOTNET11="11.0.0"
ODT="officedeploymenttool_20527-20150.exe"
ODT_URL="https://download.microsoft.com/download/6c1eeb25-cf8b-41d9-8d0d-cc1dbc032140/$ODT"
# 04-tools.ps1's pin (#86): commit and byte hash together.
SYSMON_CONFIG_COMMIT="1836897f12fbd6a0a473665ef6abc34a6b497e31"
SYSMON_CONFIG_SHA256="055febc600e6d7448cdf3812307275912927a62b1f94d0d933b64b294bc87162"
# OpenPGP primary key fingerprints the signatures must chain to.
MOZILLA_FPR="14F26682D0916CDD81E37B6D61B7B526D98F0353"
TDF_FPR="C2839ECAD9408FBE9531C3E9F434A1EFAFEEAEA3"

prov="$cache/provenance.tsv"
printf 'file\tsource_url\tsize\tsha256\tverification\n' >"$prov.new"

fetch() { # url dest
  curl -fsSL --retry 5 --retry-delay 5 -A 'Mozilla/5.0' -o "$2.part" "$1"
  mv "$2.part" "$2"
}
record() { # file url verification
  printf '%s\t%s\t%s\t%s\t%s\n' "$(basename "$1")" "$2" "$(stat -c %s "$1")" "$(sha256sum "$1" | cut -d' ' -f1)" "$3" >>"$prov.new"
  echo "ok  $(basename "$1"): $3"
}
import_keys() { # gnupghome keyfile
  rm -rf "$1"
  install -d -m 0700 "$1"
  GNUPGHOME="$1" gpg --batch --quiet --import "$2" 2>/dev/null
  [[ -s $1/pubring.kbx ]] || {
    echo "could not import $2" >&2; exit 1
  }
}
gpg_verify() { # keyring sig file fpr
  local out
  out=$(gpgv --keyring "$1" --status-fd 1 "$2" "$3" 2>/dev/null) || {
    echo "BAD SIGNATURE on $3" >&2; exit 1
  }
  grep -q "VALIDSIG .* $4\$" <<<"$out" || {
    echo "signature on $3 is not from primary key $4" >&2; exit 1
  }
}

# --- Authenticode -----------------------------------------------------------
# Checked inside the guest, before anything is installed, by
# 05-offline-software.ps1 (Get-AuthenticodeSignature: status Valid and the
# expected signer, or the build stops); Windows carries the Microsoft roots
# the publishers chain to. Here the expected signer is recorded with the hash.
authenticode() { # file expected-signer-regex
  echo "Authenticode required in the guest: signer /$2/"
}
OSSL=true

# --- Sysinternals Suite ---------------------------------------------------
f="$cache/SysinternalsSuite.zip"
u="https://download.sysinternals.com/files/SysinternalsSuite.zip"
fetch "$u" "$f"
rm -rf "$work/si" && mkdir -p "$work/si" && (cd "$work/si" && python3 -I -m zipfile -e "$f" .)
for exe in Procmon64.exe Sysmon64.exe Autoruns64.exe autorunsc64.exe; do
  [[ -f $work/si/$exe ]] || {
    echo "SysinternalsSuite.zip lacks $exe" >&2; exit 1
  }
done
record "$f" "$u" "no vendor hash published; Authenticode (Microsoft Corporation) required in the guest on Procmon64/Sysmon64/autorunsc64"

# --- sysmon-config (pinned commit, hash from 04-tools.ps1) -----------------
f="$cache/sysmonconfig-export.xml"
u="https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/$SYSMON_CONFIG_COMMIT/sysmonconfig-export.xml"
fetch "$u" "$f"
[[ $(sha256sum "$f" | cut -d' ' -f1) == "$SYSMON_CONFIG_SHA256" ]] || {
  echo "sysmon-config hash mismatch" >&2; exit 1
}
record "$f" "$u" "sha256 matches the pin in 04-tools.ps1 (commit $SYSMON_CONFIG_COMMIT)"

# --- Google Chrome enterprise MSI -------------------------------------------
f="$cache/googlechromestandaloneenterprise64.msi"
u="https://dl.google.com/dl/chrome/install/googlechromestandaloneenterprise64.msi"
fetch "$u" "$f"
record "$f" "$u" "no vendor hash published; $(authenticode "$f" 'O ?= ?Google LLC')"

# --- Firefox ESR (SHA512SUMS + OpenPGP) ---------------------------------------
base="https://ftp.mozilla.org/pub/firefox/releases/$FIREFOX_ESR"
fetch "$base/SHA512SUMS" "$work/SHA512SUMS"
fetch "$base/SHA512SUMS.asc" "$work/SHA512SUMS.asc"
fetch "$base/KEY" "$work/mozilla.KEY"
import_keys "$work/gnupg-mozilla" "$work/mozilla.KEY"
gpg_verify "$work/gnupg-mozilla/pubring.kbx" "$work/SHA512SUMS.asc" "$work/SHA512SUMS" "$MOZILLA_FPR"
f="$cache/firefox-esr-$FIREFOX_ESR-win64-en-US.msi"
u="$base/win64/en-US/Firefox%20Setup%20$FIREFOX_ESR.msi"
fetch "$u" "$f"
want=$(grep -F "  win64/en-US/Firefox Setup $FIREFOX_ESR.msi" "$work/SHA512SUMS" | cut -d' ' -f1)
[[ -n $want && $(sha512sum "$f" | cut -d' ' -f1) == "$want" ]] || {
  echo "Firefox sha512 mismatch" >&2; exit 1
}
record "$f" "$u" "sha512 matches SHA512SUMS, SHA512SUMS.asc OpenPGP-valid from Mozilla $MOZILLA_FPR; $(authenticode "$f" 'O ?= ?Mozilla Corporation')"

# --- LibreOffice (OpenPGP .asc + mirror sha256) -------------------------------
f="$cache/LibreOffice_${LIBREOFFICE}_Win_x86-64.msi"
u="https://download.documentfoundation.org/libreoffice/stable/$LIBREOFFICE/win/x86_64/LibreOffice_${LIBREOFFICE}_Win_x86-64.msi"
fetch "$u" "$f"
fetch "$u.asc" "$work/lo.asc"
fetch "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x$TDF_FPR" "$work/tdf.asc"
import_keys "$work/gnupg-tdf" "$work/tdf.asc"
gpg_verify "$work/gnupg-tdf/pubring.kbx" "$work/lo.asc" "$f" "$TDF_FPR"
lo_sha=$(curl -fsSL "$u.sha256" | grep -oE '^[0-9a-f]{64}' || true)
[[ -z $lo_sha || $lo_sha == "$(sha256sum "$f" | cut -d' ' -f1)" ]] || {
  echo "LibreOffice sha256 mismatch" >&2; exit 1
}
record "$f" "$u" "OpenPGP .asc valid from The Document Foundation $TDF_FPR${lo_sha:+; sha256 matches $u.sha256}; $(authenticode "$f" 'Document Foundation')"

# --- 7-Zip (7-zip.org redirects to the author's GitHub release) ---------------
f="$cache/$SEVENZIP_FILE"
u="https://www.7-zip.org/a/$SEVENZIP_FILE"
fetch "$u" "$f"
want=$(curl -fsSL "https://api.github.com/repos/ip7z/7zip/releases/tags/$SEVENZIP_TAG" |
  python3 -I -c "import json,sys; print(next(a['digest'] for a in json.load(sys.stdin)['assets'] if a['name']=='$SEVENZIP_FILE').split(':')[1])")
[[ $(sha256sum "$f" | cut -d' ' -f1) == "$want" ]] || {
  echo "7-Zip sha256 mismatch" >&2; exit 1
}
record "$f" "$u" "sha256 matches the ip7z/7zip $SEVENZIP_TAG GitHub release digest (7-zip.org redirects there)"

# --- Adobe Acrobat Reader (enterprise distribution) ---------------------------
f="$cache/AcroRdrDCx64${ACROBAT}_en_US.exe"
u="https://ardownload2.adobe.com/pub/adobe/acrobat/win/AcrobatDC/$ACROBAT/AcroRdrDCx64${ACROBAT}_en_US.exe"
fetch "$u" "$f"
record "$f" "$u" "no vendor hash published; $(authenticode "$f" 'O ?= ?Adobe Inc')"

# --- Visual C++ redistributables -------------------------------------------------
for arch in x64 x86; do
  f="$cache/vc_redist.$arch.exe"
  u="https://aka.ms/vs/17/release/vc_redist.$arch.exe"
  fetch "$u" "$f"
  record "$f" "$u" "no vendor hash published; $(authenticode "$f" 'O ?= ?Microsoft Corporation')"
done

# --- .NET desktop runtimes (sha512 from the release metadata) --------------------
for spec in "$DOTNET10:x64" "$DOTNET10:x86" "$DOTNET11:x64"; do
  ver=${spec%%:*} arch=${spec#*:} chan=${ver%.*}
  name="windowsdesktop-runtime-$ver-win-$arch.exe"
  meta=$(curl -fsSL "https://builds.dotnet.microsoft.com/dotnet/release-metadata/$chan/releases.json")
  read -r u want < <(python3 -I -c "
import json,sys
d=json.loads(sys.stdin.read())
r=next(r for r in d['releases'] if r['release-version']=='$ver')
f=next(f for f in r['windowsdesktop']['files'] if f['name']=='windowsdesktop-runtime-win-$arch.exe')
print(f['url'], f['hash'])" <<<"$meta")
  f="$cache/$name"
  fetch "$u" "$f"
  [[ $(sha512sum "$f" | cut -d' ' -f1) == "$want" ]] || {
    echo "$name sha512 mismatch" >&2; exit 1
  }
  record "$f" "$u" "sha512 matches the .NET $chan release metadata; $(authenticode "$f" 'O ?= ?Microsoft Corporation')"
done

# --- Office Deployment Tool ---------------------------------------------------------
f="$cache/$ODT"
fetch "$ODT_URL" "$f"
record "$f" "$ODT_URL" "no vendor hash published; $(authenticode "$f" 'O ?= ?Microsoft Corporation')"

mv "$prov.new" "$prov"
chmod -R go-rwx "$cache"

# One CD image for the build (Joliet + Rock Ridge, volume label the
# provisioners look for).
xorriso -as mkisofs -quiet -J -R -V APIARYOFF -o "$build_root/offline.iso.part" "$cache"
mv "$build_root/offline.iso.part" "$build_root/offline.iso"
chmod 0400 "$build_root/offline.iso"
echo "offline cache ready: $cache ($(du -sh "$cache" | cut -f1)), $build_root/offline.iso"
