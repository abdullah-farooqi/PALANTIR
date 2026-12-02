#!/usr/bin/env bash
# The two setup scripts must do everything themselves: the master prints a join code, and the host
# script uses it to join the VPN, close the port to the ordinary network and register itself.
# Docker, Tailscale, systemctl, nft and curl are stand-ins; nothing on this machine is changed.
set -u
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
MASTER="$ROOT/scripts/Automatic-Master-Server-Setup.sh"
HOST="$ROOT/scripts/Automatic-Host-Setup.sh"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
FAILED=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; FAILED=1; [ ! -f "$WORK/out" ] || tail -n 25 "$WORK/out" | sed 's/^/     | /'; fi; }

block() { sed -n "/^# >>> $2/,/^# <<< $2/p" "$1"; }
block "$MASTER" auto-setup > "$WORK/a"; block "$HOST" auto-setup > "$WORK/b"
check "both scripts carry the same install and VPN steps" '[ -s "$WORK/a" ] && cmp -s "$WORK/a" "$WORK/b"'
check "scripts print and prompt with echo only" \
  '! grep -nE "(^|[^a-zA-Z_])printf\b|read [^#]*-p |^[[:space:]]*cat <<" "$ROOT"/scripts/*.sh'

export STATE="$WORK/state"
mkdir -p "$WORK/bin" "$STATE" "$WORK/repo/frontend/node_modules"
cp -r "$ROOT/scripts" "$ROOT/sql" "$ROOT/.env.example" "$WORK/repo/"
stub() { { echo '#!/bin/sh'; echo 'args="$*"; echo "'"$1"' $args" >> "$STATE/calls.log"'; cat; } > "$WORK/bin/$1"; chmod +x "$WORK/bin/$1"; }
for tool in docker npm systemctl sysctl iptables nft ufw firewall-cmd lsof; do echo 'exit 0' | stub "$tool"; done
echo 'exit 1' | stub lsof
echo '[ "$1" = -n ] && shift; exec "$@"' | stub sudo
echo 'exit 0' | stub ss
stub tailscale <<'STUB'
case "$1" in
  status) [ -f "$STATE/vpn-up" ] ;;
  ip) [ -f "$STATE/vpn-up" ] && echo 100.64.0.7 ;;
  up) for a in "$@"; do case "$a" in --auth-key=file:*) cp "${a#--auth-key=file:}" "$STATE/used-key" ;; esac; done; touch "$STATE/vpn-up" ;;
esac
STUB
# curl: health checks succeed; a registration answers with the code in $STATE/register-code.
stub curl <<'STUB'
out=""; wants_code=0
while [ $# -gt 0 ]; do
  case "$1" in
    -o) out=$2; shift ;;
    -w) wants_code=1; shift ;;
    -K) cat > "$STATE/curl-stdin"; shift ;;
    --data) echo "$2" > "$STATE/body"; shift ;;
  esac
  shift
done
[ -z "$out" ] || echo '{}' > "$out"
[ "$wants_code" = 0 ] || { cat "$STATE/register-code" 2>/dev/null || echo 201; }
exit 0
STUB
reset() { rm -f "$STATE"/*; : > "$STATE/calls.log"; }

# ── master: joins the VPN, shares only the API, prints a join code ──
KEY=tskey-auth-TEST0123456789
run_master() { env -u PALANTIR_TS_AUTHKEY PATH="$WORK/bin:$PATH" "$@" timeout 90 bash "$WORK/repo/scripts/Automatic-Master-Server-Setup.sh" < /dev/null > "$WORK/out" 2>&1; }

reset; cp "$ROOT/.env.example" "$WORK/repo/.env"
run_master PALANTIR_TS_AUTHKEY="$KEY"
CODE=$(grep -m1 '^PAL1-' "$WORK/out")
check "master: unattended run prints a join code" '[ -n "$CODE" ]'
check "master: joins with the key from a private file, not the command line" \
  'grep -qx "$KEY" "$STATE/used-key" && ! grep "^tailscale " "$STATE/calls.log" | grep -q "$KEY"'
check "master: shares the API port with the VPN only" 'grep -qx "tailscale serve --bg --tcp=8765 tcp://127.0.0.1:8000" "$STATE/calls.log"'
check "master: builds the UI in Docker, without Node.js" 'grep -q "docker build --build-arg PALANTIR_UI_ROLE=admin" "$STATE/calls.log" && ! grep -q "^npm" "$STATE/calls.log"'
check "master: the join file is private" '[ "$(stat -c %a "$WORK/repo/.palantir-join")" = 600 ] && [ "$(head -n1 "$WORK/repo/.palantir-join")" = "$CODE" ]'

reset; cp "$ROOT/.env.example" "$WORK/repo/.env"; rm -f "$WORK/repo/.palantir-join"
run_master
# shellcheck disable=SC2034  # read inside the eval below
STATUS=$?
check "master: with no key and no terminal it still finishes, and says why hosts cannot join" \
  '[ "$STATUS" -eq 0 ] && grep -q "VPN is not set up" "$WORK/out" && ! grep -q "^PAL1-" "$WORK/out" && [ ! -e "$WORK/repo/.palantir-join" ]'

# ── host: join code handling ──
mkdir -p "$WORK/empty/dir"
dry_host() { ( cd "$WORK/empty/dir" && env -u PALANTIR_AGENT_TOKEN -u AGENT_AUTH_TOKEN PATH="$WORK/bin:$PATH" DRY_RUN=1 PALANTIR_JOIN_CODE="$1" bash "$HOST" < /dev/null ) > "$WORK/out" 2>&1; }
reset
check "host: accepts the master's join code" \
  'dry_host "$CODE" && grep -q "PALANTIR_MASTER_URL=http://100.64.0.7:8765" "$WORK/out" && grep -q "PALANTIR_AGENT_TOKEN=palantir-agent-" "$WORK/out"'
check "host: rejects a truncated code" '! dry_host "${CODE:0:60}" && grep -q "incomplete or damaged" "$WORK/out"'
# shellcheck disable=SC2034  # read inside the eval below
EVIL="PAL1-$({ echo "PALANTIR_MASTER_URL=\$(touch $WORK/owned)"; echo "PALANTIR_AGENT_TOKEN=$(printf 'a%.0s' $(seq 40))"; echo "PALANTIR_ENROLL_TOKEN=$(printf 'b%.0s' $(seq 40))"; } | base64 | tr -d '\n')"
check "host: a hostile code is rejected and nothing in it runs" '! dry_host "$EVIL" && [ ! -e "$WORK/owned" ]'

# ── host: the whole script as root (a user namespace: root in name only) ──
if [ "$(id -u)" != 0 ] && unshare -r true 2>/dev/null; then
  mkdir -p "$WORK/etc/systemd/system" "$WORK/full"
  sed -e "s#/etc/systemd/system/palantir-firewall.service#$WORK/etc/systemd/system/palantir-firewall.service#" \
      -e "s#/etc/palantir/#$WORK/etc/palantir/#" -e "s#/etc/sysctl.d#$WORK/etc/sysctl.d#g" "$HOST" > "$WORK/full/setup.sh"
  full_host() { ( cd "$WORK/empty/dir" && env -u PALANTIR_AGENT_TOKEN -u AGENT_AUTH_TOKEN PATH="$WORK/bin:$PATH" DOCKER_HOST= PALANTIR_JOIN_CODE="$CODE" unshare -r bash "$WORK/full/setup.sh" < /dev/null ) > "$WORK/out" 2>&1; }
  line() { grep -n -m1 -- "$1" "$STATE/calls.log" | cut -d: -f1; }

  reset
  check "host: installs, joins and registers with no questions" 'full_host && grep -q "is registered on the master" "$WORK/out"'
  check "host: registers its VPN address" 'grep -q "\"collector_url\":\"http://100.64.0.7:20000\"" "$STATE/body"'
  check "host: the enrollment token is not on a command line" \
    'grep -q "Authorization: Bearer palantir-enroll-" "$STATE/curl-stdin" && ! grep "^curl " "$STATE/calls.log" | grep -q "palantir-enroll-"'
  check "host: closes the port to the ordinary network" \
    'grep -q "tcp dport 20000 drop" "$WORK/etc/palantir/collector-firewall.nft" && grep -qx "systemctl restart palantir-firewall.service" "$STATE/calls.log" && ! grep -q "^ufw allow" "$STATE/calls.log"'
  check "host: the old collector is removed only after the VPN works" '[ "$(line "^tailscale up")" -lt "$(line "^docker rm -f palantir-collector")" ]'
  reset; echo 409 > "$STATE/register-code"
  check "host: an already listed name is explained, not an error" 'full_host && grep -q "already has a host named" "$WORK/out"'
  reset; echo 502 > "$STATE/register-code"
  check "host: a registration that keeps failing is reported as a failure" '! full_host && grep -q "Could not register" "$WORK/out"'
  cp "$WORK/etc/palantir/collector-firewall.nft" "${KEEP_RULES:-/dev/null}" 2>/dev/null || true
else
  echo "skip full host run (needs unprivileged user namespaces)"
fi

exit "$FAILED"
