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

# In a checkout, the running containers that carry a token are recreated, ui and edge included (they are in compose
# profiles, so a plain "docker compose up -d" would leave them on the old token). Docker is a stand-in.
mkdir -p "$WORK/repo/scripts" "$WORK/bin"
cp "$ROOT/scripts/Rotate-Secrets.sh" "$WORK/repo/scripts/"
printf 'PALANTIR_API_ADMIN_TOKEN=%s\n' "$OLD" > "$WORK/repo/.env"
cat > "$WORK/bin/docker" <<STUB
#!/bin/sh
echo "docker \$*" >> "$WORK/calls"
case "\$1" in ps) cat "$WORK/running" ;; esac
exit 0
STUB
chmod +x "$WORK/bin/docker"
printf 'palantir-backend\npalantir-ui\npalantir-edge\npalantir-celery-beat\n' > "$WORK/running"; : > "$WORK/calls"
env -u PALANTIR_ENV_FILE PATH="$WORK/bin:$PATH" bash "$WORK/repo/scripts/Rotate-Secrets.sh" admin > /dev/null 2>&1
check "rotating recreates the running backend, ui and edge on the new token" \
  'grep -qx "docker compose --profile ui --profile edge up -d --no-deps backend ui edge" "$WORK/calls"'
: > "$WORK/calls"
env -u PALANTIR_ENV_FILE PATH="$WORK/bin:$PATH" bash "$WORK/repo/scripts/Rotate-Secrets.sh" --finish > /dev/null 2>&1
check "--finish recreates them too, so none keeps a dropped token" 'grep -q "up -d --no-deps backend ui edge" "$WORK/calls"'
: > "$WORK/running"; : > "$WORK/calls"
env -u PALANTIR_ENV_FILE PATH="$WORK/bin:$PATH" bash "$WORK/repo/scripts/Rotate-Secrets.sh" admin > /dev/null 2>&1
check "with nothing running, nothing is started" '! grep -q "compose" "$WORK/calls"'
exit "$FAILED"
