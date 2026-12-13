#!/usr/bin/env bash
# shellcheck disable=SC2034  # variables are read inside the quoted expressions check() evals
# Hosts install ":latest" by default, so only a full release tag may move it. A merge to main must not.
# The tag-choosing lines are taken from .github/workflows/cd.yml itself, so this test cannot drift from it.
set -u
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
FAILED=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; FAILED=1; sed 's/^/     | /' "$WORK/out"; fi; }

# From the line that builds "sha" up to the line that prints the chosen tags.
sed -n '/sha="sha-/,/echo "Tags to publish/p' "$ROOT/.github/workflows/cd.yml" | sed 's/^ *//' > "$WORK/choose.sh"
[ -s "$WORK/choose.sh" ] || { echo "FAIL could not find the tag-choosing step in cd.yml"; exit 1; }

tags_for() {  # $1 = GITHUB_REF
  GITHUB_SHA=0123456789abcdef GITHUB_REF="$1" GITHUB_REF_NAME="${1#refs/*/}" bash "$WORK/choose.sh" > "$WORK/out" 2>&1
  sed -n 's/^Tags to publish: //p' "$WORK/out"
}

TAGS=$(tags_for refs/tags/v1.2.3)
check "a full release tag publishes the version and moves latest" '[ "$TAGS" = "1.2.3 sha-0123456 latest" ]'
TAGS=$(tags_for refs/heads/main)
check "a merge to main publishes main and the commit, and does not move latest" '[ "$TAGS" = "main sha-0123456" ]'
TAGS=$(tags_for refs/tags/v1.2.3-rc1)
check "a release candidate does not move latest" '[ "$TAGS" = "1.2.3-rc1 sha-0123456" ]'
TAGS=$(tags_for refs/heads/feature/x)
check "a feature branch publishes its own tags and never moves latest" '[ -n "$TAGS" ] && [[ "$TAGS" != *latest* ]]'

exit "$FAILED"
