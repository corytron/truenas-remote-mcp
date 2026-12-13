#!/usr/bin/env bash
# The repository's checks (design §9.2). CI's jobs each run a part of this script:
#   tools/check.sh                 everything (before a commit)
#   tools/check.sh go changelog    named parts: secrets | go | workflows | changelog | upgrade
# "Go checks" = go, "Secrets and private data" = secrets, "Workflow lint" = workflows,
# "Upgrade test" = upgrade (design §7.1; needs Docker and gh).
# A part whose tool is missing is skipped on your machine and fails when CI is set.
# Private data: gitleaks over the tree and the whole history (.gitleaks.toml),
# plus, on the owner's machine, every fixed string in local/private-patterns.txt.
set -euo pipefail
cd "$(dirname "$0")/.."
fail=0
parts=("$@"); [ ${#parts[@]} -gt 0 ] || parts=(secrets go changelog workflows upgrade)
want() { local p; for p in "${parts[@]}"; do [ "$p" = "$1" ] && return 0; done; return 1; }
need() { command -v "$1" >/dev/null && return 0; echo "$1 is not installed"; [ -z "${CI:-}" ] || fail=1; return 1; }
# Pinned tool versions (bump deliberately; CI runs the same script).
STATICCHECK_VERSION=v0.8.2     # honnef.co/go/tools
GOVULNCHECK_VERSION=v1.11.0    # golang.org/x/vuln

if want secrets; then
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
fi

if want go && [ -f go.mod ]; then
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

if want changelog && [ -f go.mod ]; then
  echo "== changelog"
  go run ./tools/changelog check || fail=1
fi

if want workflows; then
  echo "== workflows (actionlint)"
  if need actionlint; then actionlint || fail=1; fi
fi

if want upgrade; then
  echo "== upgrade test (latest release to this tree)"
  if ! docker info >/dev/null 2>&1; then
    if [ -n "${CI:-}" ]; then echo "upgrade test: Docker is not available"; fail=1
    else echo "upgrade test skipped: no Docker (CI runs it)"; fi
  elif need gh; then tools/upgrade-test.sh || fail=1; fi
fi

[ "$fail" -eq 0 ] && echo "all checks passed" || { echo "CHECKS FAILED"; exit 1; }
