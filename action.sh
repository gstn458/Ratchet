#!/usr/bin/env bash
# Runs inside action.yml. On a pull request, scans the base commit first and compares.
set -euo pipefail

ratchet="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/ratchet.py"
work="$(mktemp -d)"
trap 'git worktree remove --force "$work/base" >/dev/null 2>&1 || true; rm -rf "$work"' EXIT

case "$FAIL_ON" in new|any|never) ;; *) echo "fail-on must be new, any or never" >&2; exit 2 ;; esac

common=()
while IFS= read -r glob; do
  if [ -n "$glob" ]; then common+=("--exclude=$glob"); fi
done <<< "${EXCLUDE:-}"

args=("--cbom=$CBOM" "--markdown=$work/summary.md")
if [ -n "${SARIF:-}" ]; then args+=("--sarif=$SARIF"); fi
if [ "$FAIL_ON" = any ]; then args+=(--fail-on-vulnerable); fi

if [ -n "${BASE_SHA:-}" ]; then
  git cat-file -e "$BASE_SHA^{commit}" 2>/dev/null || git fetch --quiet --depth=1 origin "$BASE_SHA"
  git worktree add --quiet --detach "$work/base" "$BASE_SHA"
  mkdir -p "$work/base/$SCAN_PATH"   # the directory may be new in this pull request
  python3 "$ratchet" "$work/base/$SCAN_PATH" ${common[@]+"${common[@]}"} --cbom "$work/base.json" >/dev/null
  args+=("--baseline=$work/base.json")
  if [ "$FAIL_ON" = new ]; then args+=(--fail-on-new); fi
fi

code=0
python3 "$ratchet" "$SCAN_PATH" ${common[@]+"${common[@]}"} "${args[@]}" || code=$?
if [ -f "$work/summary.md" ]; then cat "$work/summary.md" >> "${GITHUB_STEP_SUMMARY:-/dev/null}"; fi
exit "$code"
