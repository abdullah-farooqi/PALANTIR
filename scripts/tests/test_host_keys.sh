#!/usr/bin/env bash
# shellcheck disable=SC2034  # CODE is read inside the eval of check()
# Registering on a master gives the host a key of its own, and a closed port is reported.
# Docker, curl, sudo and systemctl are stand-ins, so nothing on this machine is touched.
set -u
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
FAILED=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; FAILED=1; sed 's/^/     | /' "$WORK/out"; fi; }

mkdir -p "$WORK/bin" "$WORK/state" "$WORK/home" "$WORK/repo"
export STATE="$WORK/state"
cat > "$WORK/bin/curl" <<'STUB'
#!/bin/sh
# registration: keep the body (read from stdin); answer 201, or what is in $STATE/reply (first line the
# status, the rest the response body, which goes to the file given with -o)
out=/dev/null; prev=""
for arg in "$@"; do [ "$prev" = -o ] && out=$arg; prev=$arg; done
case "$*" in
  *"palantir-ca.crt"*)
    # the master's certificate authority: only the answer for the address that was asked for
    cp "$STATE/ca.crt" "$out"; exit 0 ;;
  *"/api/v1/nodes"*)
    printf '%s\n' "$*" > "$STATE/curl-args"
    cat > "$STATE/body"
    if [ -f "$STATE/reply" ]; then sed -n '2,$p' "$STATE/reply" > "$out"; sed -n 1p "$STATE/reply" | tr -d '\n'; else printf 201; fi ;;
esac
exit 0
STUB
cat > "$WORK/bin/systemctl" <<'STUB'
#!/bin/sh
case "$*" in *"is-active"*palantir-firewall*) [ -f "$STATE/old-firewall" ] && exit 0 ;; esac
exit 1
STUB
for tool in sysctl iptables; do printf '#!/bin/sh\nexit 0\n' > "$WORK/bin/$tool"; done
# docker keeps what "run" was given: the command line, and whether the key reached it through the environment
cat > "$WORK/bin/docker" <<'STUB'
#!/bin/sh
# the environment of a collector that is already running here (empty when there is none)
if [ "$1" = inspect ]; then cat "$STATE/container-env" 2>/dev/null; exit 0; fi
if [ "$1" = run ]; then
  printf '%s\n' "$*" > "$STATE/docker-run"
  env | grep -c '^PALANTIR_AGENT_TOKEN=' > "$STATE/docker-env"
fi
exit 0
STUB
for tool in sudo ss pgrep; do printf '#!/bin/sh\nexit 1\n' > "$WORK/bin/$tool"; done
printf '#!/bin/sh\necho "ERROR: You need to be root to run this script" >&2\nexit 1\n' > "$WORK/bin/ufw"
chmod +x "$WORK/bin/"*
# a master's .env in the current folder: its shared key must never be sent to another master
FLEET=fleet-key-0123456789abcdef0123456789abcdef
echo "AGENT_AUTH_TOKEN=$FLEET" > "$WORK/repo/.env"
echo "ENABLED=no" > "$WORK/ufw.conf"
cd "$WORK/repo" || exit 1

run_host() {  # $1 = enroll token, further arguments are VAR=value
  local enroll=$1; shift
  rm -f "$STATE/body"
  env -u PALANTIR_AGENT_TOKEN -u AGENT_AUTH_TOKEN HOME="$WORK/home" PATH="$WORK/bin:$PATH" UFW_CONF="$WORK/ufw.conf" \
    PALANTIR_MASTER_URL=http://192.0.2.10:8000 PALANTIR_ENROLL_TOKEN="$enroll" "$@" \
    timeout 90 bash "$ROOT/scripts/Automatic-Host-Setup.sh" < /dev/null > "$WORK/out" 2>&1
}
sent_key() { sed -n 's/.*"agent_token":"\([^"]*\)".*/\1/p' "$STATE/body"; }

run_host enroll-A; CODE=$?
FIRST=$(sent_key)
check "the host makes its own key and registers it" '[ "$CODE" -eq 0 ] && [[ "$FIRST" == palantir-host-* ]] && grep -q "Registered on the master" "$WORK/out"'
check "the shared key from a nearby .env is not used" '! grep -q "$FLEET" "$STATE/body" "$WORK/out"'
check "the key is not printed" '! grep -q "$FIRST" "$WORK/out"'
check "the key file is private" '[ "$(stat -c %a "$WORK"/home/.config/palantir/host-key-*)" = 600 ]'
run_host enroll-A
check "running setup again keeps the key" '[ "$(sent_key)" = "$FIRST" ]'
run_host enroll-B
check "another master gets another key" '[[ "$(sent_key)" == palantir-host-* ]] && [ "$(sent_key)" != "$FIRST" ]'
run_host enroll-A PALANTIR_AGENT_TOKEN="$FLEET"
check "a command from an older master still works, and sends no key" '[ -f "$STATE/body" ] && ! grep -q agent_token "$STATE/body"'

check "a firewall that is off is not mentioned" '! grep -qiE "ufw|need to be root" "$WORK/out"'
echo "ENABLED=yes" > "$WORK/ufw.conf"; run_host enroll-A
check "an active firewall that could not be opened is reported with the command" \
  'grep -q "sudo ufw allow 20000/tcp" "$WORK/out" && ! grep -q "need to be root" "$WORK/out"'
echo "ENABLED=no" > "$WORK/ufw.conf"; touch "$STATE/old-firewall"; run_host enroll-A
check "the old PALANTIR firewall service is reported with how to remove it" \
  'grep -q "nft delete table inet palantir" "$WORK/out"'

run_host enroll-A
check "the host key is not on the docker command line, and still reaches the container" \
  '! grep -q "PALANTIR_AGENT_TOKEN=" "$STATE/docker-run" && grep -q -- "-e PALANTIR_AGENT_TOKEN " "$STATE/docker-run" && [ "$(cat "$STATE/docker-env")" = 1 ]'
run_host enroll-A PALANTIR_AGENT_TOKEN="$FLEET"
check "a key given on the command line is not on the docker command line either" '! grep -q "$FLEET" "$STATE/docker-run"'
run_host enroll-A PALANTIR_AGENT_TOKEN="$FLEET" DRY_RUN=1
check "a dry run does not print the key" '! grep -q "$FLEET" "$WORK/out"'
run_host enroll-C HOME=/proc/none; CODE=$?
check "a key that cannot be saved stops setup instead of enrolling a key that will be lost" '[ "$CODE" -ne 0 ] && grep -q "cannot save" "$WORK/out"'

# a reinstall must not lose the key: the running collector still holds it
rm -f "$STATE/body"
KEPT=palantir-host-0123456789abcdef0123456789abcdef0123456789abcdef
printf 'PATH=/usr/bin\nPALANTIR_AGENT_TOKEN=%s\n' "$KEPT" > "$STATE/container-env"
run_host enroll-D HOME="$WORK/home2"
check "a reinstall reuses the key of the collector that is already running" '[ "$(sent_key)" = "$KEPT" ]'
check "and saves it again, privately" '[ "$(stat -c %a "$WORK"/home2/.config/palantir/host-key-*)" = 600 ] && [ "$(cat "$WORK"/home2/.config/palantir/host-key-*)" = "$KEPT" ]'
printf 'PALANTIR_AGENT_TOKEN=%s\n' "$FLEET" > "$STATE/container-env"
run_host enroll-E HOME="$WORK/home3"
check "a shared key found in the running collector is never taken as the host's own" '[[ "$(sent_key)" == palantir-host-* ]] && [ "$(sent_key)" != "$FLEET" ]'
rm -f "$STATE/container-env"

# the master refuses a known host: the person must see why and what to do
printf '409\n{"detail":"The master holds a different key for this host. An admin must register it again."}' > "$STATE/reply"
run_host enroll-F HOME="$WORK/home4"
check "a refusal from the master is shown with its reason" 'grep -q "holds a different key" "$WORK/out" && grep -q "NOT updated" "$WORK/out"'
rm -f "$STATE/reply"

# a master that speaks HTTPS with its own certificate authority: trusted by fingerprint, never by the network
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$WORK/ca.key" -out "$STATE/ca.crt" -subj "/CN=palantir-test-ca" -days 2 2>/dev/null
CA_SHA=$(openssl x509 -noout -fingerprint -sha256 -in "$STATE/ca.crt" | sed 's/.*=//; s/://g')
run_host enroll-G HOME="$WORK/home5" PALANTIR_MASTER_URL=https://192.0.2.10:8444 PALANTIR_MASTER_CA_SHA256="$CA_SHA"; CODE=$?
check "a master whose certificate authority matches the fingerprint is used, over HTTPS with that authority" \
  '[ "$CODE" -eq 0 ] && grep -q -- "--cacert $WORK/home5/.config/palantir/master-ca-" "$STATE/curl-args" && grep -q "Registered on the master" "$WORK/out"'
check "the collector gets the authority too, for its own address reports" \
  'grep -q -- "/etc/palantir/master-ca.crt:ro" "$STATE/docker-run" && grep -q "PALANTIR_MASTER_CA=/etc/palantir/master-ca.crt" "$STATE/docker-run"'
check "the authority file is private" '[ "$(stat -c %a "$WORK"/home5/.config/palantir/master-ca-*.crt)" = 600 ]'
rm -f "$STATE/body" "$STATE/curl-args"
run_host enroll-H HOME="$WORK/home6" PALANTIR_MASTER_URL=https://192.0.2.10:8444 PALANTIR_MASTER_CA_SHA256=0000000000000000000000000000000000000000000000000000000000000000; CODE=$?
check "another machine answering for the master is refused, and nothing is sent to it" \
  '[ "$CODE" -ne 0 ] && grep -q "does not have the fingerprint" "$WORK/out" && [ ! -f "$STATE/body" ]'
run_host enroll-I HOME="$WORK/home7"
check "plain HTTP to another machine is warned about" 'grep -q "plain HTTP" "$WORK/out"'

exit "$FAILED"
