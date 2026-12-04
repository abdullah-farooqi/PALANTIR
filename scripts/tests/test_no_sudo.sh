#!/usr/bin/env bash
# shellcheck disable=SC2034  # CODE is read inside the eval of check()
# The host installer needs permission to use Docker, not root. Docker, sudo and the network tools are stand-ins,
# so nothing on this machine is touched. The stand-in "sudo" fails like a machine with no passwordless sudo.
set -u
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
FAILED=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; FAILED=1; sed 's/^/     | /' "$WORK/out"; fi; }

mkdir -p "$WORK/bin" "$WORK/state" "$WORK/empty/dir"
cat > "$WORK/bin/docker" <<'STUB'
#!/bin/sh
echo "docker $*" >> "$STATE/calls.log"
case "$1" in
  info) [ -f "$STATE/no-docker-access" ] && { echo "permission denied while trying to connect to the docker API at unix:///var/run/docker.sock" >&2; exit 1; }
        [ -f "$STATE/docker-stopped" ] && { echo "Cannot connect to the Docker daemon. Is the docker daemon running?" >&2; exit 1; }
        exit 0 ;;
  image) exit 1 ;;
  pull) echo "stub: no network" >&2; exit 1 ;;
esac
exit 0
STUB
printf '#!/bin/sh\necho "sudo $*" >> "$STATE/calls.log"\nexit 1\n' > "$WORK/bin/sudo"
printf '#!/bin/sh\n[ "$1" = "-n" ] && { echo 0; exit 0; }\necho "sysctl $*" >> "$STATE/calls.log"\nexit 1\n' > "$WORK/bin/sysctl"
printf '#!/bin/sh\nexit 0\n' > "$WORK/bin/iptables"
chmod +x "$WORK/bin/"*
export STATE="$WORK/state"
cd "$WORK/empty/dir" || exit 1   # no .env here, so no token is picked up by accident

run_host() {
  : > "$STATE/calls.log"
  env -u PALANTIR_AGENT_TOKEN -u AGENT_AUTH_TOKEN PALANTIR_AGENT_TOKEN=0123456789abcdef0123456789abcdef \
    PATH="$WORK/bin:$PATH" timeout 60 bash "$ROOT/scripts/Automatic-Host-Setup.sh" < /dev/null > "$WORK/out" 2>&1
}

run_host; CODE=$?
check "runs as a normal user: reaches the image download without asking for sudo" \
  '[ "$CODE" -ne 0 ] && grep -qx "docker pull abdullahahmadfarooqi/palantir-host-collector:latest" "$STATE/calls.log" && ! grep -qi "with sudo or as root" "$WORK/out"'
check "extras that need root are skipped quietly, and only ever with sudo -n" \
  '! grep -E "^sudo " "$STATE/calls.log" | grep -qv "^sudo -n" && grep -q "IPv4 forwarding was left as it is" "$WORK/out"'

touch "$STATE/no-docker-access"; run_host; CODE=$?
check "a user outside the docker group is told how to join it, and nothing is changed" \
  '[ "$CODE" -eq 1 ] && grep -q "usermod -aG docker" "$WORK/out" && ! grep -q "^docker pull" "$STATE/calls.log"'
rm "$STATE/no-docker-access"; touch "$STATE/docker-stopped"; run_host; CODE=$?
check "a stopped Docker is reported as such" \
  '[ "$CODE" -eq 1 ] && grep -q "not answering" "$WORK/out" && ! grep -q "usermod" "$WORK/out"'

exit "$FAILED"
