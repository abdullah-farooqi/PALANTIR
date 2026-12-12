#!/usr/bin/env bash
# Rotating a token keeps the old one as a previous token until --finish, and never prints either token.
# shellcheck disable=SC2034  # OLD, NEW and out are read inside the eval of check()
set -u
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
export PALANTIR_ENV_FILE="$WORK/.env"
FAILED=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; FAILED=1; fi; }
OLD=$(printf 'o%.0s' $(seq 40))
printf 'PALANTIR_API_ADMIN_TOKEN=%s\nOTHER=keep\n' "$OLD" > "$WORK/.env"; chmod 640 "$WORK/.env"
out=$(bash "$ROOT/scripts/Rotate-Secrets.sh" admin 2>&1)
NEW=$(sed -n 's/^PALANTIR_API_ADMIN_TOKEN=//p' "$WORK/.env")
check "a new token replaces the old one" '[ -n "$NEW" ] && [ "$NEW" != "$OLD" ] && [ ${#NEW} -ge 32 ]'
check "the old token is kept as a previous token for its role" 'grep -qx "PALANTIR_API_PREVIOUS_TOKENS=admin:$OLD" "$WORK/.env"'
check "other settings and the file mode are kept" 'grep -qx "OTHER=keep" "$WORK/.env" && [ "$(stat -c %a "$WORK/.env")" = 640 ]'
check "no token is printed" '! printf %s "$out" | grep -q -e "$OLD" -e "$NEW"'
bash "$ROOT/scripts/Rotate-Secrets.sh" admin >/dev/null 2>&1
check "rotating again keeps both retired tokens" '[ "$(sed -n "s/^PALANTIR_API_PREVIOUS_TOKENS=//p" "$WORK/.env" | tr "," "\n" | wc -l)" -eq 2 ]'
bash "$ROOT/scripts/Rotate-Secrets.sh" --finish >/dev/null 2>&1
check "--finish drops the retired tokens" 'grep -qx "PALANTIR_API_PREVIOUS_TOKENS=" "$WORK/.env"'
check "a token that is not set is not invented" '! bash "$ROOT/scripts/Rotate-Secrets.sh" read >/dev/null 2>&1'
exit "$FAILED"
