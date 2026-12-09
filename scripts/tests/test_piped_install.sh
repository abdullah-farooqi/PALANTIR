#!/usr/bin/env bash
# The documented install is "curl ... | bash": the script must run to its end when piped,
# and take answers from the terminal only. DRY_RUN prints the docker command instead of running it;
# docker, sysctl and iptables are stand-ins, so nothing on this machine is touched.
set -u
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
FAILED=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; FAILED=1; sed 's/^/     | /' "$WORK/out"; fi; }

mkdir -p "$WORK/bin" "$WORK/empty/dir"
for tool in docker sysctl iptables; do
  printf '#!/bin/sh\nexit 0\n' > "$WORK/bin/$tool"
done
chmod +x "$WORK/bin/"*
cp "$ROOT/scripts/Automatic-Host-Setup.sh" "$WORK/setup.sh"
cd "$WORK/empty/dir" || exit 1   # no .env here, so no token is picked up by accident

TOKEN=0123456789abcdef0123456789abcdef
PIPED="env -u PALANTIR_AGENT_TOKEN -u AGENT_AUTH_TOKEN PATH=$WORK/bin:$PATH DRY_RUN=1"

# $1 = what the user types, one answer per line, on a real pseudo-terminal
on_terminal() {
  { sleep 1; printf '%b' "$1"; sleep 3; } |
    timeout 30 script -qec "cat $WORK/setup.sh | $PIPED ${2:-} bash" /dev/null > "$WORK/out" 2>&1
}

on_terminal "" "PALANTIR_AGENT_TOKEN=$TOKEN"
check "piped with a token reaches the docker command" 'grep -q "name palantir-collector" "$WORK/out"'

on_terminal "1\n$TOKEN\n"
# The terminal itself echoes what the test types, so only the docker line is checked for the value.
check "piped without a token asks on the terminal, and the answer reaches docker by name, not by value" \
  'grep -q -- "-e PALANTIR_AGENT_TOKEN " "$WORK/out" && ! grep -q "PALANTIR_AGENT_TOKEN=$TOKEN" "$WORK/out"'

cat "$WORK/setup.sh" | setsid -w $PIPED bash > "$WORK/out" 2>&1
# shellcheck disable=SC2034  # read inside the eval below
STATUS=$?
check "no terminal and no token stops without deploying" \
  '[ "$STATUS" -ne 0 ] && grep -q "Setup aborted" "$WORK/out" && ! grep -q "name palantir-collector" "$WORK/out"'

exit "$FAILED"
