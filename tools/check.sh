#!/usr/bin/env bash
# The repository's checks; CI's "Checks" job runs exactly this (design §9.2).
# Private data: gitleaks over the tree and the whole history (.gitleaks.toml),
# plus, on the owner's machine, every fixed string in local/private-patterns.txt.
set -euo pipefail
cd "$(dirname "$0")/.."
fail=0
# Pinned tool versions (bump deliberately; CI runs the same script).
STATICCHECK_VERSION=v0.8.2     # honnef.co/go/tools
GOVULNCHECK_VERSION=v1.11.0    # golang.org/x/vuln

echo "== secrets and private data (gitleaks)"
# Scan only what git would track (local/ and other ignored files stay out).
scan=$(mktemp -d); trap 'rm -rf "$scan"' EXIT
git ls-files -z --cached --others --exclude-standard | xargs -0 -r cp --parents -t "$scan"
gitleaks dir "$scan" --no-banner --redact -c .gitleaks.toml --exit-code 1 || fail=1
if git rev-parse --verify HEAD >/dev/null 2>&1; then
  gitleaks git . --no-banner --redact -c .gitleaks.toml --exit-code 1 || fail=1
fi

if [ -f local/private-patterns.txt ]; then
  echo "== owner's private patterns (local/private-patterns.txt)"
  files=$(git ls-files --cached --others --exclude-standard)
  if [ -n "$files" ] && grep -n -F -i -f <(grep -v '^\s*\(#\|$\)' local/private-patterns.txt) $files; then
    echo "private value found in a tracked file (above)"; fail=1
  fi
  for m in $(git log --format=%H 2>/dev/null); do
    if git log -1 --format=%B "$m" | grep -q -F -i -f <(grep -v '^\s*\(#\|$\)' local/private-patterns.txt); then
      echo "private value in commit message $m"; fail=1
    fi
  done
fi

if [ -f go.mod ]; then
  echo "== go"
  test -z "$(gofmt -l .)" || { gofmt -l .; fail=1; }
  go vet ./... || fail=1
  go test ./... || fail=1
  echo "== short fuzz"
  go test ./internal/truenas -run '^$' -fuzz '^FuzzDecodeFrame$' -fuzztime 5s || fail=1
  go test ./internal/mcp -run '^$' -fuzz '^FuzzSanitize$' -fuzztime 5s || fail=1
  for f in FuzzParseAuthorize FuzzParseTokenForm; do
    go test ./internal/oauth -run '^$' -fuzz "^$f\$" -fuzztime 5s || fail=1
  done
  echo "== staticcheck ${STATICCHECK_VERSION}"
  go run "honnef.co/go/tools/cmd/staticcheck@${STATICCHECK_VERSION}" ./... || fail=1
  echo "== govulncheck ${GOVULNCHECK_VERSION}"
  go run "golang.org/x/vuln/cmd/govulncheck@${GOVULNCHECK_VERSION}" ./... || fail=1
fi

[ "$fail" -eq 0 ] && echo "all checks passed" || { echo "CHECKS FAILED"; exit 1; }
