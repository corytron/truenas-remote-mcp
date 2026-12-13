#!/usr/bin/env bash
# The upgrade test (design §7.1): the latest released image writes real data
# (passkey, OAuth grant, change journal) into a temp /data, then this tree's
# build must keep all of it working, and must refuse data from a newer format.
# The old release is resolved at run time on purpose (newest v* release, then
# pinned by digest for the run), so it always tests upgrading from what users
# currently run. Needs Docker and gh (GH_TOKEN in CI). UPGRADE_FROM=<tag> pins the old release.
set -euo pipefail
cd "$(dirname "$0")/.."
repo=ghcr.io/corytron/truenas-remote-mcp
tag=${UPGRADE_FROM:-$(gh release list --exclude-drafts --limit 20 --json tagName -q '[.[].tagName | select(startswith("v"))][0]')}
[ -n "$tag" ] || { echo "no v* release found"; exit 1; }
digest=$(docker buildx imagetools inspect "$repo:$tag" --format '{{json .Manifest.Digest}}' | tr -d '"')
old="$repo@$digest"
echo "== upgrade test: from $tag ($old) to this tree"
docker pull -q "$old" >/dev/null
mkdir -p build; work=$(mktemp -d "$PWD/build/upgrade.XXXXXX"); trap 'rm -rf "$work"' EXIT
CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=upgrade-test" -o "$work/new" ./cmd/truenas-remote-mcp
UPGRADE_OLD_IMAGE="$old" UPGRADE_OLD_TAG="$tag" UPGRADE_NEW_BINARY="$work/new" \
  go test -count=1 -tags upgrade -timeout 5m -v ./test/upgrade
