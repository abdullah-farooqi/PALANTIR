#!/usr/bin/env bash
# shellcheck disable=SC2034  # CODE is read inside the eval of check()
# The native installer picks the host's service manager (systemd, OpenRC, runit) and, when Python or tcpdump is missing,
# prints the exact package command for the distro. Only --dry-run is used, with stand-in Pythons and os-release files.
set -u
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
FAILED=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; FAILED=1; sed 's/^/     | /' "$WORK/out"; fi; }

GOOD=0123456789abcdef0123456789abcdef
mkdir -p "$WORK/bin"
# Every Python name the installer may pick is a stand-in that is too old, so the host's own Pythons never decide a result.
cat > "$WORK/bin/python3" <<'STUB'
#!/bin/sh
case "$*" in *version_info*) exit 1 ;; esac
echo "Python 3.9.0"
STUB
chmod +x "$WORK/bin/python3"
for name in python3.13 python3.12 python3.11 python3.10; do ln -s python3 "$WORK/bin/$name"; done

release() {  # release NAME ID ID_LIKE VERSION_ID -> $WORK/NAME
  printf 'ID=%s\nID_LIKE="%s"\nVERSION_ID="%s"\n' "$2" "$3" "$4" > "$WORK/$1"
}
release debian debian "" 12
release rocky9 rocky "rhel centos fedora" 9.9
release rhel8 rhel "fedora" 8.10
release al2023 amzn fedora 2023
release al2 amzn "centos rhel fedora" 2
release suse opensuse-leap "suse opensuse" 15.6
release alpine alpine "" 3.25
release unknown nixos "" 24.11

# With the old stand-in Python the installer refuses; the refusal must say what to install on this distro.
refused() {  # refused RELEASE
  env -u PALANTIR_MASTER_URL -u PALANTIR_ADVERTISE_URL -u PALANTIR_MASTER_CA PATH="$WORK/bin:$PATH" PALANTIR_OS_RELEASE="$WORK/$1" \
    PALANTIR_AGENT_TOKEN=$GOOD bash "$ROOT/scripts/Install-Collector-Service.sh" --dry-run > "$WORK/out" 2>&1
}
refused debian; CODE=$?
check "Debian family is told the apt command" '[ "$CODE" -ne 0 ] && grep -q "apt install python3 python3-venv tcpdump" "$WORK/out"'
refused rocky9; CODE=$?
check "Rocky 9 is told to add python3.12 beside its 3.9" '[ "$CODE" -ne 0 ] && grep -q "dnf install python3.12 tcpdump" "$WORK/out"'
refused al2023; CODE=$?
check "Amazon Linux 2023 gets the dnf command" 'grep -q "dnf install python3.12 tcpdump" "$WORK/out"'
refused rhel8; CODE=$?
check "RHEL 8 is pointed at python3.11" 'grep -q "dnf install python3.11 tcpdump" "$WORK/out"'
refused al2; CODE=$?
check "Amazon Linux 2 has no new enough Python, so it is sent to Docker" '! grep -q "dnf install" "$WORK/out" && grep -q "Docker collector" "$WORK/out"'
refused suse; CODE=$?
check "openSUSE gets the zypper command" 'grep -q "zypper install python311 tcpdump" "$WORK/out"'
refused alpine; CODE=$?
check "Alpine gets the apk command" 'grep -q "apk add python3 py3-pip tcpdump" "$WORK/out"'
refused unknown; CODE=$?
check "an unknown distro gets no invented command, only the Docker route" '[ "$CODE" -ne 0 ] && ! grep -qE "(apt|dnf|zypper|apk) (install|add)" "$WORK/out" && grep -q "Docker collector" "$WORK/out"'

# The service manager: PALANTIR_INIT overrides detection (for hosts that hide it, and for these tests).
install_with() {  # install_with INIT
  env -u PALANTIR_MASTER_URL -u PALANTIR_ADVERTISE_URL -u PALANTIR_MASTER_CA PALANTIR_INIT="$1" \
    PALANTIR_AGENT_TOKEN=$GOOD bash "$ROOT/scripts/Install-Collector-Service.sh" --dry-run > "$WORK/out" 2>&1
}
install_with systemd; CODE=$?
check "systemd installs the unit and enables it" '[ "$CODE" -eq 0 ] && grep -q "^+ install -m 0644 .*deploy/systemd/palantir-collector.service /etc/systemd/system/palantir-collector.service" "$WORK/out" && grep -q "^+ systemctl enable palantir-collector" "$WORK/out"'
install_with openrc; CODE=$?
check "OpenRC installs an init script, adds it to the default runlevel and restarts it" '[ "$CODE" -eq 0 ] && grep -q "^+ install -m 0755 .*deploy/openrc/palantir-collector /etc/init.d/palantir-collector" "$WORK/out" && grep -q "^+ rc-update add palantir-collector default" "$WORK/out" && grep -q "^+ rc-service palantir-collector restart" "$WORK/out" && ! grep -q systemctl "$WORK/out"'
install_with runit; CODE=$?
check "runit installs a service directory and links it where runsvdir looks" '[ "$CODE" -eq 0 ] && grep -q "^+ install -m 0755 .*deploy/runit/run /etc/sv/palantir-collector/run" "$WORK/out" && grep -q "^+ ln -sfn /etc/sv/palantir-collector /.*service/palantir-collector" "$WORK/out" && ! grep -q systemctl "$WORK/out"'
install_with launchd; CODE=$?
check "an unknown service manager is refused" '[ "$CODE" -ne 0 ] && grep -q "PALANTIR_INIT" "$WORK/out"'

# The shipped service files must carry what the systemd unit carries: the host mount points and the environment file.
check "the OpenRC script sets the host paths, reads the environment file and is supervised" 'grep -q "HOST_ROOT=/" "$ROOT/deploy/openrc/palantir-collector" && grep -q "collector.env" "$ROOT/deploy/openrc/palantir-collector" && grep -q "supervise-daemon" "$ROOT/deploy/openrc/palantir-collector"'
check "the runit run script sets the host paths and reads the environment file" 'grep -q "HOST_ROOT=/" "$ROOT/deploy/runit/run" && grep -q "collector.env" "$ROOT/deploy/runit/run" && head -1 "$ROOT/deploy/runit/run" | grep -q "^#!/bin/sh"'

exit "$FAILED"
