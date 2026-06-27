#!/usr/bin/env bash
# Reproducible third-source benign corpus: real, multi-line, maintainer-written bash
# from canonical benign repos. Independent of nl2bash/tldr. Used by _eval_harness.load_github_benign().
set -euo pipefail
DEST="${1:-/tmp/benign-real}"
REPOS=("ohmybash/oh-my-bash" "Bash-it/bash-it" "nvm-sh/nvm")
rm -rf "$DEST"; mkdir -p "$DEST"; cd "$DEST"
for r in "${REPOS[@]}"; do
  echo "cloning $r ..."
  git clone --depth 1 --quiet "https://github.com/$r.git" "$(basename "$r")"
done
n=$(find . -path '*/.git/*' -prune -o -type f \( -name '*.sh' -o -name '*.bash' \) -print | wc -l | tr -d ' ')
echo "harvested $n shell scripts into $DEST"
