#!/usr/bin/env bash
# Usage: publish.sh PROGRAM LIST EDITION-FOLDER
#
# Puts one edition into the branch "lists". That branch holds the last edition of
# every list as one single commit without a parent, so the repository does not
# grow. The commit is replaced only if it is still the one that was compared
# with. If somebody published in between, everything is compared again.
set -euo pipefail
program=$1 list=$2 edition=$3
branch=refs/heads/lists

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export GIT_INDEX_FILE=$work/index
export GIT_AUTHOR_NAME='github-actions[bot]' GIT_COMMITTER_NAME='github-actions[bot]'
export GIT_AUTHOR_EMAIL='41898282+github-actions[bot]@users.noreply.github.com'
export GIT_COMMITTER_EMAIL=$GIT_AUTHOR_EMAIL

for _ in 1 2 3; do
  git fetch --quiet --depth=1 origin "$branch"
  last=$(git rev-parse FETCH_HEAD)
  rm -rf "$work/last"
  mkdir "$work/last"
  git archive "$last" | tar -x -C "$work/last"

  code=0
  "$program" check -list "$list" -last "$work/last" "$edition" 2>&1 | tee "$work/said" || code=$?
  case "$code" in
    0 | 6) ;;       # 6 is good too, but a person must look
    5) exit 0 ;;    # today's edition is there already
    *) exit "$code" ;;
  esac

  git read-tree "$last"
  for file in "$list.tsv.gz" "$list-evidence.tsv"; do
    git update-index --add --cacheinfo "100644,$(git hash-object -w "$edition/$file"),$file"
  done
  new=$(git commit-tree -m 'The last edition of every list' "$(git write-tree)")
  published=yes
  if ! git push --quiet --force-with-lease="$branch:$last" origin "$new:$branch"; then
    # The answer may be lost although the push succeeded. What the branch holds decides.
    git fetch --quiet --depth=1 origin "$branch" || { echo "nobody knows whether $list was published, look at the branch"; exit 1; }
    git diff --quiet "$new" FETCH_HEAD -- "$list.tsv.gz" "$list-evidence.tsv" || published=no
  fi
  if [ "$published" = yes ]; then
    if [ "$code" = 6 ]; then
      echo "$list was published, but $(tail -n 1 "$work/said")"
    else
      echo "$list was published"
    fi
    exit "$code"
  fi
  echo 'the push was refused, comparing again with what is there now'
done
exit 1
