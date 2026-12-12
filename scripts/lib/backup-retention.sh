# shellcheck shell=bash
# backup-retention.sh: which essentials archives to prune (#4517).
#
# The USB disk keeps the newest KEEP_NEWEST archives (default 30) PLUS the first
# archive of each month for the last KEEP_MONTHS calendar months (default 12, counted
# back from the newest archive's month, that month included). The monthly keepers are
# the long-range history: a nightly run under a plain "newest 30" rule lost the
# 2026-11-17 snapshot at 00:12Z on 2026-12-12 with no copy left anywhere.
#
# Pure function, no I/O beyond stdin/stdout, so a test can feed it names:
#
#   backup_retention_prune_list [KEEP_NEWEST [KEEP_MONTHS]] < names > to-delete
#
# stdin: archive file names, one per line, any order, with or without a leading
# directory. Only apiary-essentials-<YYYYMMDD>T<HHMMSS>Z.tar.gz.gpg names count; the
# .sha256 files and anything else are ignored (never listed for deletion). stdout: the
# names to delete, oldest first, exactly as given. The stamp is UTC and sorts
# chronologically as text, so no date parsing is involved.

backup_retention_prune_list() {
  local keep_newest=${1:-30} keep_months=${2:-12}
  local -a names=() keep_flag=()
  local line base n i newest_idx idx month
  local -A first_of_month=()

  while IFS= read -r line; do
    base=${line##*/}
    [[ $base =~ ^apiary-essentials-([0-9]{4})([0-9]{2})[0-9]{2}T[0-9]{6}Z\.tar\.gz\.gpg$ ]] || continue
    names+=("$line")
  done < <(awk -F/ '{print $NF "\t" $0}' | sort | cut -f2-)
  n=${#names[@]}
  [[ $n -gt 0 ]] || return 0

  # Newest KEEP_NEWEST (names are sorted ascending by stamp).
  for ((i = 0; i < n; i++)); do keep_flag[i]=0; done
  for ((i = n - 1; i >= 0 && i >= n - keep_newest; i--)); do keep_flag[i]=1; done

  # First archive of each month, for the KEEP_MONTHS months up to the newest archive's.
  [[ ${names[n - 1]##*/} =~ ^apiary-essentials-([0-9]{4})([0-9]{2}) ]]
  newest_idx=$((10#${BASH_REMATCH[1]} * 12 + 10#${BASH_REMATCH[2]}))
  for ((i = 0; i < n; i++)); do
    [[ ${names[i]##*/} =~ ^apiary-essentials-([0-9]{4})([0-9]{2}) ]]
    month=${BASH_REMATCH[1]}${BASH_REMATCH[2]}
    [[ -z ${first_of_month[$month]:-} ]] && first_of_month[$month]=$i
  done
  for month in "${!first_of_month[@]}"; do
    idx=$((10#${month:0:4} * 12 + 10#${month:4:2}))
    if ((idx > newest_idx - keep_months)); then keep_flag[${first_of_month[$month]}]=1; fi
  done

  for ((i = 0; i < n; i++)); do
    [[ ${keep_flag[i]} -eq 1 ]] || printf '%s\n' "${names[i]}"
  done
}
