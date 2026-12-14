#!/usr/bin/env bash
# Visual regression for the owner pages (design §8): render every page with
# fake data (pageshots), screenshot it with headless Chrome in dark and light
# at 1280 and 390 wide, and compare with the approved mockup screenshots
# through gpu_toolkit.imgdiff (which takes the GPU via gpu.acquire).
#   tools/pageshots/shots.sh REF_DIR [OUT_DIR]
# REF_DIR holds the approved shots, <page>-<theme>-<width>.png (kept out of
# the repository). Prints SSIM per page; exits non-zero if imgdiff fails.
# Chrome's --force-prefers-reduced-motion also shrinks the headless layout
# viewport (by 142 px in height, and the 390 px width no longer matches the
# phone media queries), so by default the shots use the same flags as the
# approved ones, and pageshots stops the animations in its static copies
# instead (virtual time alone left some shots mid fade-in). REDUCED_MOTION=1
# adds the flag anyway.
set -euo pipefail
ref=$(realpath "${1:?usage: shots.sh REF_DIR [OUT_DIR]}")
cd "$(dirname "$0")/../.."
out=$(realpath -m "${2:-build/pageshots}")
gpu=${GPU_TOOLKIT:-$HOME/projects/gpu-toolkit}
rm -rf "$out"; mkdir -p "$out/html" "$out/shots" "$out/ref" "$out/diff"
go run ./tools/pageshots -out "$out/html"
jobs=()
for f in "$out"/html/*-dark.html "$out"/html/*-light.html; do
  b=$(basename "$f" .html)
  h=1100; case $b in connected*) h=1500;; esac
  jobs+=("$f|$out/shots/$b-1280.png|1280,$h" "$f|$out/shots/$b-390.png|390,2000")
done
printf '%s\n' "${jobs[@]}" | xargs -P 8 -I{} bash -c 'IFS="|" read -r src png size <<< "{}"; ud=$(mktemp -d -p "'"$out"'"); google-chrome --headless=new --no-sandbox --disable-gpu --hide-scrollbars '"${REDUCED_MOTION:+--force-prefers-reduced-motion}"' --user-data-dir="$ud" --virtual-time-budget=4000 --window-size=$size --screenshot="$png" "file://$src" >/dev/null 2>&1; rm -rf "$ud"'
for p in "$out"/shots/*.png; do
  n=$(basename "$p")
  if [ -f "$ref/$n" ]; then ln -s "$ref/$n" "$out/ref/$n"; else echo "no reference for $n"; rm "$p"; fi
done
cd "$gpu"
.venv/bin/python -m gpu_toolkit.imgdiff --pairs "$out/ref" "$out/shots" --out "$out/diff" --threshold 0.85 --max-mean -1
