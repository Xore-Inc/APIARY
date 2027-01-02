#!/usr/bin/env bash
# Commit the changed tracked files as the bot and push them as a bump branch.
#   push-bump.sh BRANCH MESSAGE_FILE
#
# A run can be repeated, whole or only its failed jobs, after it has pushed already. Then the
# same files push nothing, and other files go on top of the branch as one more commit, so the
# branch and its pull request stay the only ones. Never a force push, and never over a commit
# that somebody else put on the branch. The same steps as tools/push-bump.sh in apiary-build.
set -euo pipefail

branch=$1
message=$2
bot="github-actions[bot]"
mail="41898282+github-actions[bot]@users.noreply.github.com"

git config user.name "$bot"
git config user.email "$mail"
git switch -q -c "$branch"
git commit -qa --cleanup=verbatim -F "$message"

remote=$(git ls-remote origin "refs/heads/$branch" | cut -f1)
if [ -n "$remote" ]; then
  git fetch -q origin "refs/heads/$branch"
  if git diff --quiet HEAD FETCH_HEAD; then
    echo "$branch has these changes already, nothing pushed."
    exit 0
  fi
  base=$(git rev-parse HEAD~1)
  # Read whole before it is searched: a pipe into grep -q can fail with pipefail and let it pass.
  authors=$(git log --format='%ae %ce' "$base..FETCH_HEAD")
  if ! git merge-base --is-ancestor "$base" FETCH_HEAD ||
    { [ -n "$authors" ] && grep -qvxF "$mail $mail" <<<"$authors"; }; then
    echo "::error::$branch holds other commits than this run's, left alone"
    exit 1
  fi
  # This attempt's files, on top of what the earlier one pushed.
  next=$(git commit-tree "HEAD^{tree}" -p FETCH_HEAD -F "$message")
  git reset -q --soft "$next"
fi
git push -q origin "HEAD:refs/heads/$branch"
echo "Pushed $branch."
