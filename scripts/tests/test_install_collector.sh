#!/usr/bin/env bash
# shellcheck disable=SC2034  # variables are read inside the quoted expressions check() evals
# The native installer writes the collector's environment file as root. Its values must be checked first,
# and the file must carry the address the collector reports to the master. Only --dry-run is used:
# nothing on this machine is installed or written.
set -u
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
FAILED=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; FAILED=1; sed 's/^/     | /' "$WORK/out"; fi; }

GOOD=0123456789abcdef0123456789abcdef
install_dry() {  # VAR=value ...
  env -u PALANTIR_MASTER_URL -u PALANTIR_ADVERTISE_URL -u PALANTIR_MASTER_CA "$@" \
    bash "$ROOT/scripts/Install-Collector-Service.sh" --dry-run > "$WORK/out" 2>&1
}

install_dry PALANTIR_AGENT_TOKEN=short; CODE=$?
# shellcheck disable=SC2034  # CODE is read inside the eval of check()
check "a token the master would refuse is refused before anything is written" '[ "$CODE" -ne 0 ] && grep -q "ERROR" "$WORK/out"'

install_dry PALANTIR_AGENT_TOKEN="$GOOD" PALANTIR_MASTER_URL=$'http://192.0.2.10:8000\nLD_PRELOAD=/tmp/x.so'; CODE=$?
check "a master URL with a line break cannot add environment lines" '[ "$CODE" -ne 0 ] && grep -q "ERROR" "$WORK/out"'

install_dry PALANTIR_AGENT_TOKEN="$GOOD" PALANTIR_MASTER_URL=192.0.2.10:8000; CODE=$?
check "a master URL without http:// or https:// is refused (the heartbeat could never send)" '[ "$CODE" -ne 0 ] && grep -q "ERROR" "$WORK/out"'

install_dry PALANTIR_AGENT_TOKEN="$GOOD" PALANTIR_MASTER_URL=http://192.0.2.10:8000 PALANTIR_ADVERTISE_URL=http://192.0.2.77:20000; CODE=$?
check "the address the master should use is written to the environment file" \
  '[ "$CODE" -eq 0 ] && grep -q "^+ PALANTIR_ADVERTISE_URL=http://192.0.2.77:20000" "$WORK/out"'
check "the token is not printed" '! grep -q "$GOOD" "$WORK/out"'

check "an upgrade restarts a running collector, so the new code is what runs" \
  'grep -q "^+ systemctl restart palantir-collector" "$WORK/out" && ! grep -q "enable --now" "$WORK/out"'

TOKEN_FILE="$WORK/host-key"
printf '%s\n' "$GOOD" > "$TOKEN_FILE"
install_dry PALANTIR_AGENT_TOKEN_FILE="$TOKEN_FILE" PALANTIR_MASTER_URL=http://192.0.2.10:8000; CODE=$?
check "the key can come from the host's key file, so it never sits on a sudo command line" \
  '[ "$CODE" -eq 0 ] && grep -q "^+ PALANTIR_AGENT_TOKEN=<hidden>" "$WORK/out" && ! grep -q "$GOOD" "$WORK/out"'
install_dry PALANTIR_AGENT_TOKEN_FILE="$WORK/missing"; CODE=$?
check "a key file that cannot be read stops the install" '[ "$CODE" -ne 0 ] && grep -q "ERROR" "$WORK/out"'

exit "$FAILED"
