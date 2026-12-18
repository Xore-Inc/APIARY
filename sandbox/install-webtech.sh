#!/usr/bin/env bash
# install-webtech.sh: the web-technology fingerprints of the web-page analysis
# (#4338 addendum 2), installed on the sandbox host as data.
#
# Source: HTTP Archive's maintained Wappalyzer technology definitions,
# github.com/HTTPArchive/wappalyzer, licence GPL-3.0. They are NOT part of this
# repository: this script fetches one pinned commit (tarball SHA-256 checked),
# keeps only src/technologies/*.json, src/categories.json and the LICENSE, and
# records where they came from in source.json. sandbox/windows/orchestrate/webtech.py
# (our own matcher) reads them; nothing executes them.
#
#   sudo sandbox/install-webtech.sh            install the pinned commit
#   sudo sandbox/install-webtech.sh --check    say what is installed
#
# Bumping: set COMMIT and SHA256 to a newer commit's values (curl the tarball,
# sha256sum it), re-run. The previous version stays beside it; `current` moves.
set -euo pipefail

COMMIT=80f13e1d078b1b93dd52a8a4a320a1d26f1a8845
SHA256=396570c946e547680167df93fa821a3b513f60b8786b540ab515414ab48a001a
URL="https://codeload.github.com/HTTPArchive/wappalyzer/tar.gz/${COMMIT}"
root=/var/lib/honeypot-windows-sandbox/webtech
dest="$root/$COMMIT"

if [[ "${1:-}" == "--check" ]]; then
  if [[ -f "$root/current/source.json" ]]; then
    cat "$root/current/source.json"
    echo
  else
    echo "no fingerprints installed"; exit 1
  fi
  exit 0
fi
[[ $EUID -eq 0 ]] || {
  echo "run as root" >&2; exit 1
}

if [[ ! -f "$dest/source.json" ]]; then
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' EXIT
  curl -sSfL --proto '=https' --max-time 300 --max-filesize 104857600 "$URL" -o "$tmp/src.tgz"
  echo "$SHA256  $tmp/src.tgz" | sha256sum -c --quiet -
  top="wappalyzer-${COMMIT}"
  tar -xzf "$tmp/src.tgz" -C "$tmp" --no-same-owner --no-same-permissions \
    "$top/LICENSE" "$top/src/categories.json" --wildcards "$top/src/technologies/*.json"
  install -d -m 0755 "$dest/technologies"
  # Plain files only (no links), copied by name.
  find "$tmp/$top/src/technologies" -maxdepth 1 -type f -name '*.json' -exec install -m 0644 {} "$dest/technologies/" \;
  install -m 0644 "$tmp/$top/src/categories.json" "$dest/categories.json"
  install -m 0644 "$tmp/$top/LICENSE" "$dest/LICENSE"
  count="$(find "$dest/technologies" -name '*.json' | wc -l)"
  printf '{"repository":"https://github.com/HTTPArchive/wappalyzer","commit":"%s","tarball_sha256":"%s","licence":"GPL-3.0","files":%s,"installed_at":"%s"}\n' \
    "$COMMIT" "$SHA256" "$count" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" >"$dest/source.json"
  chmod 0644 "$dest/source.json"
fi
ln -sfn "$COMMIT" "$root/current.new" && mv -T "$root/current.new" "$root/current"
cat "$root/current/source.json"
