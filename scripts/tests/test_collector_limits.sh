#!/usr/bin/env bash
# shellcheck disable=SC2034  # CODE is read inside the eval of check()
# The collector must not be able to starve the host it watches: CPU, memory and log size are capped,
# in Docker and in the native service. Docker and the host tools are stand-ins, so nothing here is touched.
set -u
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
FAILED=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; FAILED=1; sed 's/^/     | /' "$WORK/out"; fi; }

mkdir -p "$WORK/bin" "$WORK/state" "$WORK/home" "$WORK/empty"
export STATE="$WORK/state"
# docker keeps the last "run" command line; with $STATE/no-cgroup it refuses limits like rootless Docker on cgroup v1
cat > "$WORK/bin/docker" <<'STUB'
#!/bin/sh
if [ "$1" = run ]; then
  printf '%s\n' "$*" >> "$STATE/docker-run"
  case "$*" in *--memory*) [ -f "$STATE/no-cgroup" ] && { echo "docker: Error response from daemon: cgroups: cgroup mountpoint does not exist: unknown." >&2; exit 125; } ;; esac
fi
[ "$1" = pull ] && echo "Status: Image is up to date"
[ "$1" = inspect ] && exit 0
exit 0
STUB
for tool in sysctl iptables curl; do printf '#!/bin/sh\nexit 0\n' > "$WORK/bin/$tool"; done
for tool in sudo ss pgrep systemctl lsof; do printf '#!/bin/sh\nexit 1\n' > "$WORK/bin/$tool"; done
chmod +x "$WORK/bin/"*
cd "$WORK/empty" || exit 1

run_host() {
  rm -f "$STATE/docker-run"
  env -u AGENT_AUTH_TOKEN -u PALANTIR_MASTER_URL HOME="$WORK/home" PATH="$WORK/bin:$PATH" \
    PALANTIR_AGENT_TOKEN=0123456789abcdef0123456789abcdef "$@" \
    timeout 90 bash "$ROOT/scripts/Automatic-Host-Setup.sh" < /dev/null > "$WORK/out" 2>&1
}

run_host; CODE=$?
check "the collector container has CPU, memory and log-size limits" \
  '[ "$CODE" -eq 0 ] && grep -q -- "--cpus 1 " "$STATE/docker-run" && grep -q -- "--memory 512m --memory-swap 512m" "$STATE/docker-run" && grep -q -- "--log-opt max-size=10m" "$STATE/docker-run"'
run_host COLLECTOR_CPUS=2 COLLECTOR_MEMORY=1g
check "the limits can be raised for a busy host" \
  'grep -q -- "--cpus 2 --memory 1g" "$STATE/docker-run"'
touch "$STATE/no-cgroup"; run_host; CODE=$?
check "a Docker that cannot set limits still gets a collector, with a warning" \
  '[ "$CODE" -eq 0 ] && [ "$(wc -l < "$STATE/docker-run")" -eq 2 ] && ! tail -n1 "$STATE/docker-run" | grep -q -- --memory && grep -q "without CPU and memory limits" "$WORK/out"'

UNIT="$ROOT/deploy/systemd/palantir-collector.service"
: > "$WORK/out"
check "the native service has CPU and memory limits" \
  'grep -qx "CPUQuota=100%" "$UNIT" && grep -qx "MemoryMax=512M" "$UNIT"'

exit "$FAILED"
