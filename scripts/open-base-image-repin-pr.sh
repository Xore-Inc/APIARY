#!/usr/bin/env bash
# Open the PR for a base-image loop re-pin branch from the operator's machine (#3923).
#
# The Xore-Inc organization does not let GitHub Actions create pull requests, so
# .github/workflows/base-images.yml pushes ci/base-image-repin-<run id> and comments on #3923.
# A PR opened here (as a person, not with GITHUB_TOKEN) also starts its checks.
#
#   scripts/open-base-image-repin-pr.sh              # newest ci/base-image-repin-* branch
#   scripts/open-base-image-repin-pr.sh 47346258123  # a specific loop run id
#   scripts/open-base-image-repin-pr.sh --dry-run    # print the body, open nothing
#   scripts/open-base-image-repin-pr.sh --auto       # for a timer: do nothing when the newest
#                                                    # branch already had a PR or is on main
#   scripts/open-base-image-repin-pr.sh --images     # the same for the product images: branches
#                                                    # ci/image-repin-* of the nightly build (#5240)
#
# Needs `gh` (logged in with PR rights) and python3. REPO overrides the repository.
# When run inside a clone that has the local Aikido hook installed, the PR body gets the
# "Aikido: N new / M cleared" line for the branch; otherwise that line is left for you to add.
set -euo pipefail

repo="${REPO:-Xore-Inc/APIARY}"
prefix="ci/base-image-repin-"
label=base-image-repin
dry=0
auto=0
arg=""
for a in "$@"; do
  case "$a" in
    --dry-run) dry=1 ;;
    --auto) auto=1 ;;
    --images)
      prefix="ci/image-repin-"
      label=image-repin
      ;;
    -h | --help)
      sed -n '2,19p' "$0"; exit 0
      ;;
    *) arg="$a" ;;
  esac
done

command -v gh >/dev/null || {
  echo "open-base-image-repin-pr: gh not found" >&2; exit 1
}

if [ -n "$arg" ]; then
  branch="${prefix}${arg#"$prefix"}"
else
  branch="$(gh api "repos/$repo/git/matching-refs/heads/$prefix" --jq '.[].ref' |
    sed 's#^refs/heads/##' | sort -V | tail -n1)"
fi
if [ -z "$branch" ] && [ "$auto" = 1 ]; then
  echo "open-base-image-repin-pr: no re-pin branch, nothing to do"
  exit 0
fi
[ -n "$branch" ] || {
  echo "open-base-image-repin-pr: no $prefix* branch on $repo" >&2; exit 1
}
run_id="${branch#"$prefix"}"

# `--head` matches a fork's branch of the same name too; only our own branch counts.
state=open
[ "$auto" = 0 ] || state=all
existing="$(gh pr list -R "$repo" --head "$branch" --state "$state" --json url,isCrossRepository \
  -q '[.[] | select(.isCrossRepository | not)][0].url // empty')"
if [ -n "$existing" ] && [ "$dry" = 0 ]; then
  echo "open-base-image-repin-pr: $branch already has $existing"
  exit 0
fi

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

gh api "repos/$repo/compare/main...$branch" >"$tmp/compare.json"

# A re-pin that reached main in another PR leaves its branch behind.
if [ "$auto" = 1 ]; then
  jq -r '.files[] | .filename as $f | (.patch // "") | split("\n")[]
    | select(startswith("+") and (startswith("+++") | not)) | "\($f)\t\(.[1:])"' \
    "$tmp/compare.json" >"$tmp/added.tsv"
  missing=0
  while IFS=$'\t' read -r file line; do
    [ -f "$tmp/main/$file" ] || {
      mkdir -p "$tmp/main/$(dirname "$file")"
      gh api -H "Accept: application/vnd.github.raw" "repos/$repo/contents/$file?ref=main" \
        >"$tmp/main/$file" 2>/dev/null || true
    }
    grep -qxF -- "$line" "$tmp/main/$file" || missing=1
  done <"$tmp/added.tsv"
  if [ "$missing" = 0 ]; then
    echo "open-base-image-repin-pr: main already has everything in $branch"
    exit 0
  fi
fi
if [ "$label" = image-repin ]; then
  # The nightly build wrote the text into its commit.
  jq -r '.commits[-1].commit.message | sub("^[^\n]*\n\n?"; "")' "$tmp/compare.json" >"$tmp/body.md"
  printf '\nFrom the nightly build https://github.com/%s/actions/runs/%s (#5240).\n' "$repo" "$run_id" >>"$tmp/body.md"
else
  python3 - "$tmp/compare.json" "$repo" "$run_id" >"$tmp/body.md" <<'PY'
import json, re, sys
data = json.load(open(sys.argv[1]))
repo, run_id = sys.argv[2], sys.argv[3]
ref = re.compile(r"ghcr\.io/xore-inc/(base-[a-z0-9.-]+):([A-Za-z0-9._-]+)@(sha256:[0-9a-f]{64})")
rows = {}
files = []
for f in data.get("files", []):
    files.append(f["filename"])
    for line in (f.get("patch") or "").splitlines():
        if line.startswith("+") and not line.startswith("+++"):
            for name, tag, digest in ref.findall(line):
                rows.setdefault((name, tag, digest), set()).add(f["filename"])
print("Derived base-image re-pin from the daily loop run https://github.com/%s/actions/runs/%s (#3923)." % (repo, run_id))
print("Each image below was scanned clean (fixable CRITICAL/HIGH) in that run.")
print()
print("| definition | new digest | consumers |")
print("|---|---|---|")
for (name, tag, digest), fs in sorted(rows.items()):
    print("| `%s:%s` | `%s` | %s |" % (name, tag, digest, ", ".join("`%s`" % x for x in sorted(fs))))
print()
print("%d files change; only image references change." % len(files))
print()
print("Deploy after merge, through each consumer's documented path (docs/CI-CD.md, \"Derived base images\"), then verify each one live.")
PY
fi

# Aikido line, when this machine has the hook and a clone of the repository.
aik=""
hook="$HOME/.local/share/aikido-git-hooks/aikido_hook.py"
if [ -f "$hook" ] && git rev-parse --git-dir >/dev/null 2>&1; then
  if git fetch -q origin "$branch" 2>/dev/null; then
    sha="$(git rev-parse FETCH_HEAD)"
    aik="$(printf 'refs/heads/%s %s refs/heads/%s %s\n' "$branch" "$sha" "$branch" "$(printf '0%.0s' $(seq 40))" |
      python3 "$hook" pre-push origin 2>/dev/null | tail -n1 | sed 's#^.*-> ##')" || aik=""
  fi
fi
# From a timer nobody is there to fill the line in.
if [ -n "$aik" ] || [ "$auto" = 0 ]; then
  printf '\n%s\n' "${aik:-Aikido: <run scripts/aikido pre-push and paste the line>}" >>"$tmp/body.md"
fi

title="chore(images): re-pin derived base images (loop run $run_id)"
if [ "$label" = image-repin ]; then
  title="chore(images): pin the nightly build's package updates (run $run_id)"
  [ "$dry" = 1 ] || gh label create "$label" -R "$repo" --force --color 0E8A16 \
    --description "pins of the product images moved to the nightly build" >/dev/null
fi
if [ "$dry" = 1 ]; then
  echo "$title"
  echo
  cat "$tmp/body.md"; exit 0
fi
pr="$(gh pr create -R "$repo" --base main --head "$branch" --label "$label" \
  --title "$title" --body-file "$tmp/body.md")"
echo "$pr"
# One open re-pin PR at a time: the newest supersedes the rest.
gh pr list -R "$repo" --label "$label" --state open --json url,headRefName \
  -q '.[]|select(.headRefName!="'"$branch"'")|.url' | while read -r old; do
    [ -n "$old" ] && gh pr close "$old" --delete-branch --comment "Superseded by $pr."
  done
echo "Next: merge under the merge rule (PR checks and main green and finished), then deploy every re-pinned consumer."
