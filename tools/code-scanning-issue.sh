#!/usr/bin/env bash
# Keep exactly one open issue labelled "security", "Code scanning: N open alert(s) on
# main", in step with main's open code scanning alerts: created when alerts appear,
# updated with one comment when the set changes, closed when none remain. Never
# dismisses an alert, never edits a closed issue, never opens a second one.
# Needs gh and jq, GH_TOKEN with security-events: read and issues: write.
set -euo pipefail
repo=${GITHUB_REPOSITORY:-$(gh repo view --json nameWithOwner -q .nameWithOwner)}
if ! alerts=$(gh api "repos/$repo/code-scanning/alerts?state=open&ref=refs/heads/main&per_page=100" --paginate 2>/dev/null | jq -s 'add // []'); then
  echo "code scanning alerts are not readable here (not enabled yet?); nothing to do"; exit 0
fi
n=$(jq length <<<"$alerts")
title="Code scanning: $n open alert(s) on main"
body=$(jq -r --arg repo "$repo" '
  "Open code scanning alerts on `main` (kept current by `.github/workflows/code-scanning-triage.yml`; do not edit).\n",
  (sort_by(.number)[] | "- [#\(.number)](\(.html_url)) \(.rule.security_severity_level // .rule.severity): \(.rule.description) (`\(.most_recent_instance.location.path):\(.most_recent_instance.location.start_line)`)")' <<<"$alerts")
issue=$(gh issue list --repo "$repo" --label security --state open --limit 100 --json number,title,body \
  | jq -c 'map(select(.title|startswith("Code scanning:")))|.[0] // empty')
if [ "$n" -eq 0 ]; then
  if [ -n "$issue" ]; then
    gh issue close "$(jq -r .number <<<"$issue")" --repo "$repo" --comment "No open code scanning alerts remain on main."
  else
    echo "no alerts, no issue"
  fi
  exit 0
fi
if [ -z "$issue" ]; then
  gh issue create --repo "$repo" --label security --title "$title" --body "$body"
elif [ "$(jq -r .body <<<"$issue")" != "$body" ]; then
  num=$(jq -r .number <<<"$issue")
  gh issue edit "$num" --repo "$repo" --title "$title" --body "$body"
  gh issue comment "$num" --repo "$repo" --body "The set of open alerts changed: now $n."
else
  echo "issue already current"
fi
