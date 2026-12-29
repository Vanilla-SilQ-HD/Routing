#!/usr/bin/env bash
# Publish only the verified files in data-branch, keeping the lightweight, single-commit mirror.
set -euo pipefail

ref=refs/heads/data
remote_head() {
  git ls-remote --refs origin "$ref" | cut -f1
}

expected=$(remote_head)
export GIT_INDEX_FILE="$RUNNER_TEMP/routing-data-index-$$"
git read-tree --empty
git add --force --all -- data-branch/
tree=$(git write-tree --prefix=data-branch/)
if [[ -n "$expected" ]]; then
  git fetch --no-tags --depth=1 origin "$ref"
  [[ $(git rev-parse FETCH_HEAD) == "$expected" ]] || { echo "The data branch moved." >&2; exit 1; }
  if [[ $(git rev-parse "$expected^{tree}") == "$tree" ]]; then
    echo "The data branch already contains this release."
    exit 0
  fi
  if [[ -n $(git diff --name-only --no-renames --diff-filter=D "$expected^{tree}" "$tree") ]]; then
    echo "Unexpected files in the remote data branch. Refusing to remove them." >&2
    exit 1
  fi
fi

commit=$(git -c user.name='github-actions[bot]' \
  -c user.email='41898282+github-actions[bot]@users.noreply.github.com' \
  commit-tree "$tree" -m "Routing data from $RELEASE_TAG")
git push --force-with-lease="$ref:$expected" origin "$commit:$ref"
[[ $(remote_head) == "$commit" ]] || { echo "The data branch does not match the published tree." >&2; exit 1; }
echo "Verified data branch $commit."
