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

# OpenRC and runit run this file as shell, as root, on every start: no value may carry a shell character.
for bad in 'http://x;touch${IFS}/tmp/pwned' 'http://x|sh' 'http://x&y' 'http://x$(id)' 'http://x`id`' 'http://x"y' "http://x'y" 'http://x(y)' 'http://x\y'; do
  install_dry PALANTIR_AGENT_TOKEN="$GOOD" PALANTIR_MASTER_URL="$bad"; CODE=$?
  check "a master URL with a shell character is refused: $bad" '[ "$CODE" -ne 0 ] && grep -q "ERROR" "$WORK/out"'
done
install_dry PALANTIR_AGENT_TOKEN="$GOOD" PALANTIR_MASTER_URL=http://192.0.2.10:8000 PALANTIR_MASTER_CA='/etc/x;id'; CODE=$?
check "a CA path with a shell character is refused" '[ "$CODE" -ne 0 ] && grep -q "ERROR" "$WORK/out"'
install_dry PALANTIR_AGENT_TOKEN="$GOOD" PCAP_SNAPLEN='1;id'; CODE=$?
check "a packet length that is not a number is refused" '[ "$CODE" -ne 0 ] && grep -q "ERROR" "$WORK/out"'
install_dry PALANTIR_AGENT_TOKEN="$GOOD" PCAP_FILTER_EXCLUDE='port 1 $(id)'; CODE=$?
check "a capture filter that would expand in the shell is refused" '[ "$CODE" -ne 0 ] && grep -q "ERROR" "$WORK/out"'
install_dry PALANTIR_AGENT_TOKEN="$GOOD" PCAP_FILTER_EXCLUDE='port 22 or (host 10.0.0.1 and not port 80)' PALANTIR_MASTER_URL=https://master.example.com:8444/path-1_x.y; CODE=$?
check "ordinary values still pass" '[ "$CODE" -eq 0 ]'

# The os-release hook is read as text: a file given there is never run.
printf 'ID=rocky\ntouch %s/ran-by-os-release\n' "$WORK" > "$WORK/evil-os-release"
install_dry PALANTIR_AGENT_TOKEN="$GOOD" PALANTIR_OS_RELEASE="$WORK/evil-os-release"; CODE=$?
check "the os-release file is not executed" '[ ! -e "$WORK/ran-by-os-release" ]'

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
