#!/usr/bin/env bash
# Make the repository's labels match .github/labels.json (design §9.2): create the
# missing ones, update colour and description of the others, never delete (a deleted
# label loses its history on every issue); labels the file lacks are only listed.
# Needs gh and jq, and GH_TOKEN with issues: write. Run by .github/workflows/labels.yml.
set -euo pipefail
cd "$(dirname "$0")/.."
repo=${GITHUB_REPOSITORY:-$(gh repo view --json nameWithOwner -q .nameWithOwner)}
existing=$(gh api "repos/$repo/labels?per_page=100" --paginate -q '.[].name')
while IFS= read -r l; do
  name=$(jq -r .name <<<"$l"); color=$(jq -r .color <<<"$l"); desc=$(jq -r .description <<<"$l")
  if grep -qixF -- "$name" <<<"$existing"; then
    gh api -X PATCH "repos/$repo/labels/$(jq -rn --arg n "$name" '$n|@uri')" \
      -f "new_name=$name" -f "color=$color" -f "description=$desc" >/dev/null
    echo "updated $name"
  else
    gh api -X POST "repos/$repo/labels" -f "name=$name" -f "color=$color" -f "description=$desc" >/dev/null
    echo "created $name"
  fi
done < <(jq -c '.[]' .github/labels.json)
while IFS= read -r name; do
  jq -e --arg n "$name" 'map(.name|ascii_downcase)|index($n|ascii_downcase)' .github/labels.json >/dev/null \
    || echo "not in labels.json (left alone): $name"
done <<<"$existing"
