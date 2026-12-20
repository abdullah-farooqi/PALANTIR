#!/usr/bin/env bash
# Both setup scripts must clear busy ports and name conflicts on their own, without "kill -9".
# Part 1 uses real throwaway processes started by this test. Parts 2 and 3 use stand-ins for
# Docker, sudo, systemctl and the port tools, so nothing else on this machine is touched.
set -u
# The scripts under test read these from the environment, so a developer's own settings would change the result.
for name in $(compgen -e | grep -E '^(PALANTIR_|AGENT_AUTH_TOKEN$|POSTGRES_|REDIS_)'); do unset "$name"; done
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
MASTER="$ROOT/scripts/Automatic-Master-Server-Setup.sh"
HOST="$ROOT/scripts/Automatic-Host-Setup.sh"
WORK="$(mktemp -d)"
PIDS=()
cleanup() {
  local pid
  for pid in "${PIDS[@]:-}"; do [ -z "$pid" ] || kill -KILL "$pid" 2>/dev/null; done
  rm -rf "$WORK"
}
trap cleanup EXIT
FAILED=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; FAILED=1; [ ! -f "$WORK/out" ] || tail -n 15 "$WORK/out" | sed 's/^/     | /'; fi; }

takeover() { sed -n '/^# >>> port-takeover/,/^# <<< port-takeover/p' "$1"; }
takeover "$MASTER" > "$WORK/takeover.sh"
takeover "$HOST" > "$WORK/takeover-host.sh"
check "both scripts carry the same port handling" '[ -s "$WORK/takeover.sh" ] && cmp -s "$WORK/takeover.sh" "$WORK/takeover-host.sh"'
check "no script uses kill -9 or fuser -k" '! grep -hvE "^\s*#" "$ROOT"/scripts/*.sh | grep -qE "kill -(9|KILL|s KILL)|fuser -k"'

# ── 1. real processes ────────────────────────────────────────────────
mkdir -p "$WORK/nodocker" "$WORK/named"
printf '#!/bin/sh\nexit 0\n' > "$WORK/nodocker/docker"
chmod +x "$WORK/nodocker/docker"
SERVER='import signal, socket, sys, time
if sys.argv[1] == "stubborn": signal.signal(signal.SIGTERM, signal.SIG_IGN)
s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen()
print(s.getsockname()[1], flush=True)
time.sleep(120)'
PYTHON="$(readlink -f "$(command -v python3)")"

# start <polite|stubborn> [program name]; sets PID and PORT
start() {
  local program="$PYTHON"
  if [ -n "${2:-}" ]; then ln -sf "$PYTHON" "$WORK/named/$2"; program="$WORK/named/$2"; fi
  : > "$WORK/port"
  "$program" -c "$SERVER" "$1" > "$WORK/port" & PID=$!
  PIDS+=("$PID")
  for _ in $(seq 50); do PORT=$(cat "$WORK/port"); [ -n "$PORT" ] && break; sleep 0.1; done
}
free() { PATH="$WORK/nodocker:$PATH" bash -c ". '$WORK/takeover.sh'; free_port $PORT" > "$WORK/out" 2>&1; }
alive() { kill -0 "$PID" 2>/dev/null && [ "$(ps -o stat= -p "$PID" | cut -c1)" != Z ]; }

start polite
check "PALANTIR_FREE_PORTS=1: an ordinary program is asked to exit and the port is freed" 'PALANTIR_FREE_PORTS=1 free && ! alive'
start stubborn
check "a program that ignores the request is left running (no kill -9)" '! PALANTIR_FREE_PORTS=1 free && alive'
start polite sshd
check "a protected process is never signalled" '! PALANTIR_FREE_PORTS=1 free && alive && grep -q "protected process" "$WORK/out"'
start polite
check "by default nothing that is not PALANTIR's is stopped" '! free && alive'

# ── 2. containers (stand-in Docker) ──────────────────────────────────
mkdir -p "$WORK/bin"
cat > "$WORK/bin/docker" <<'STUB'
#!/bin/sh
echo "docker $*" >> "$STATE/calls.log"
args="$*"
case "$args" in
  "ps -q --filter publish="*) port=${args##*=}; [ -f "$STATE/owner-$port" ] && echo "id-$port" ;;
  "inspect -f {{.Name}} id-"*) port=${args##*-}; echo "/$(cat "$STATE/owner-$port")" ;;
  "rm -f id-"*|"stop id-"*) port=${args##*-}; rm -f "$STATE/owner-$port" "$STATE/busy-$port" ;;
  "compose up"*|"compose "*" up "*)
    if [ -f "$STATE/name-conflict" ]; then
      rm "$STATE/name-conflict"
      echo 'Error response from daemon: Conflict. The container name "/palantir-redis" is already in use by container "abc".' >&2
      exit 1
    fi ;;
esac
exit 0
STUB
# "ss" reports a port as listening while its busy- file exists. The pid is above the kernel's
# maximum, so no real process can ever be signalled from this part of the test.
cat > "$WORK/bin/ss" <<'STUB'
#!/bin/sh
for arg in "$@"; do
  case "$arg" in
    "sport = :"*) port=${arg##*:}
      [ -f "$STATE/busy-$port" ] && echo "LISTEN 0 1 127.0.0.1:$port 0.0.0.0:* users:((\"x\",pid=4999999,fd=3))" ;;
  esac
done
exit 0
STUB
for tool in npm sudo systemctl lsof; do
  printf '#!/bin/sh\necho "%s $*" >> "$STATE/calls.log"\nexit 0\n' "$tool" > "$WORK/bin/$tool"
done
printf '#!/bin/sh\nexit 1\n' > "$WORK/bin/lsof"
chmod +x "$WORK/bin/"*
export STATE="$WORK/state"
reset_state() { rm -rf "$STATE"; mkdir -p "$STATE"; : > "$STATE/calls.log"; }
occupy() { touch "$STATE/busy-$1"; [ -z "${2:-}" ] || echo "$2" > "$STATE/owner-$1"; }
stubbed_free() { PATH="$WORK/bin:$PATH" bash -c ". '$WORK/takeover.sh'; free_port $1" > "$WORK/out" 2>&1; }

reset_state; occupy 5432 other-project-db
check "PALANTIR_FREE_PORTS=1: another project's container is stopped, never deleted" \
  'PALANTIR_FREE_PORTS=1 stubbed_free 5432 && grep -qx "docker stop id-5432" "$STATE/calls.log" && ! grep -q "rm -f id-5432" "$STATE/calls.log"'
reset_state; occupy 8000 palantir-old-api
check "an old PALANTIR container is removed" 'stubbed_free 8000 && grep -qx "docker rm -f id-8000" "$STATE/calls.log"'
reset_state; occupy 5432 other-project-db
check "by default other containers keep running" \
  '! stubbed_free 5432 && ! grep -qE "^docker (stop|rm -f id-)" "$STATE/calls.log"'

# ── 3. the whole master script, unattended ───────────────────────────
mkdir -p "$WORK/repo/frontend/node_modules"
cp -R "$ROOT/scripts" "$ROOT/sql" "$ROOT/.env.example" "$WORK/repo/"
run_master() { PATH="$WORK/bin:$PATH" timeout 90 bash "$WORK/repo/scripts/Automatic-Master-Server-Setup.sh" < /dev/null > "$WORK/out" 2>&1; }

reset_state
occupy 8000 palantir-old-api       # left over from an earlier run
occupy 6379 someone-elses-redis    # another project
occupy 5432                        # cannot be freed
touch "$STATE/name-conflict"       # first "compose up" fails with a name conflict
run_master
# shellcheck disable=SC2034  # read inside the eval below
CODE=$?
check "master: finishes with no questions" '[ "$CODE" -eq 0 ] && grep -q "SERVER INITIALIZED" "$WORK/out"'
check "master: removes its old container, leaves the other project running" \
  'grep -qx "docker rm -f id-8000" "$STATE/calls.log" && ! grep -q "docker stop id-6379" "$STATE/calls.log"'
check "master: moves off a port it cannot free" 'grep -qx "PALANTIR_PORT_DB=5433" "$WORK/repo/.env"'
check "master: moves off a port another project uses" 'grep -qx "PALANTIR_PORT_REDIS=6380" "$WORK/repo/.env"'
check "master: makes a data key that is a valid Fernet key (44 url-safe base64 characters)" \
  'grep -Eq "^PALANTIR_DATA_KEY=[A-Za-z0-9_-]{43}=$" "$WORK/repo/.env"'
check "master: keeps the port its own old container held" 'grep -qx "PALANTIR_PORT_API=8000" "$WORK/repo/.env"'
check "master: prints a self-registering host command from main" \
  'grep -q "raw.githubusercontent.com/abdullah-farooqi/PALANTIR/main/.*PALANTIR_MASTER_URL=http://127.0.0.1:8000 PALANTIR_ENROLL_TOKEN=palantir-enroll-" "$WORK/out"'
# Two starts (the database, then the rest), the first one retried once.
check "master: repairs a name conflict and retries" '[ "$(grep -c "compose up" "$STATE/calls.log")" -eq 3 ]'
check "master: never uses sudo to kill" '! grep -qE "^sudo .*kill" "$STATE/calls.log"'
check "master: .env is readable only by its owner" '[ "$(stat -c %a "$WORK/repo/.env")" = 600 ]'
check "master: a fresh install refuses the shared agent key" '[ "$(grep -c "^ALLOW_SHARED_AGENT_TOKEN=" "$WORK/repo/.env")" = 1 ] && grep -qx "ALLOW_SHARED_AGENT_TOKEN=false" "$WORK/repo/.env"'
chmod 644 "$WORK/repo/.env"; sed -i "s/^ALLOW_SHARED_AGENT_TOKEN=.*/ALLOW_SHARED_AGENT_TOKEN=true/" "$WORK/repo/.env"
reset_state; run_master
check "master: an existing .env is made private and keeps its shared-key setting" \
  '[ "$(stat -c %a "$WORK/repo/.env")" = 600 ] && grep -qx "ALLOW_SHARED_AGENT_TOKEN=true" "$WORK/repo/.env"'
# ── whether other machines can reach the API: asked once on a terminal, never opened unattended ──
check "master: unattended install keeps the API closed" 'grep -qx "PALANTIR_API_BIND_IP=127.0.0.1" "$WORK/repo/.env"'
ask_master() {  # $1 = what the user types
  reset_state
  { sleep 2; printf '%b' "$1"; sleep 5; } |
    PATH="$WORK/bin:$PATH" timeout 90 script -qec "bash $WORK/repo/scripts/Automatic-Master-Server-Setup.sh" /dev/null > "$WORK/out" 2>&1
}
bind_is() { [ "$(grep '^PALANTIR_API_BIND_IP=' "$WORK/repo/.env" | tail -n1)" = "PALANTIR_API_BIND_IP=$1" ]; }
rm -f "$WORK/repo/.env"; ask_master '\n'
check "master: Enter turns on the HTTPS front door for other machines and keeps the API closed" \
  'grep -q "Will other machines connect" "$WORK/out" && grep -qx "PALANTIR_EDGE=1" "$WORK/repo/.env" && bind_is 127.0.0.1'
rm -f "$WORK/repo/.env"; ask_master 'n\n'
check "master: answering no keeps it closed" 'bind_is 127.0.0.1'
ask_master ''
check "master: the question is not repeated" '! grep -q "Will other machines connect" "$WORK/out" && bind_is 127.0.0.1'
reset_state; PALANTIR_API_BIND_IP=0.0.0.0 run_master
check "master: a value given on the command line is saved" 'bind_is 0.0.0.0'
mkdir -p "$WORK/root"; printf '#!/bin/sh\necho 0\n' > "$WORK/root/id"; chmod +x "$WORK/root/id"
reset_state
PATH="$WORK/root:$WORK/bin:$PATH" timeout 30 bash "$WORK/repo/scripts/Automatic-Master-Server-Setup.sh" < /dev/null > "$WORK/out" 2>&1
# shellcheck disable=SC2034  # read inside the eval below
CODE=$?
check "master: refuses to run as root, before touching anything" \
  '[ "$CODE" -eq 1 ] && grep -q "without sudo" "$WORK/out" && [ ! -s "$STATE/calls.log" ]'

# ── host: replace the old collector, move only if the port cannot be freed ──
host_port() {
  { echo 'RED=; NC=; YELLOW=; GREEN=; CYAN='
    cat "$WORK/takeover.sh"
    sed -n '/^prepare_collector_port() {/,/^}/p' "$HOST"
    echo 'PALANTIR_COLLECTOR_PORT=20000; PORT_MOVED_FROM=""'
    echo 'prepare_collector_port; echo "RESULT $PALANTIR_COLLECTOR_PORT"'
  } > "$WORK/host.sh"
  PATH="$WORK/bin:$PATH" bash "$WORK/host.sh" > "$WORK/out" 2>&1
}
reset_state; occupy 20000 palantir-collector
check "host: replaces the old collector and keeps its port" \
  'host_port && grep -qx "RESULT 20000" "$WORK/out" && grep -qx "docker rm -f palantir-collector" "$STATE/calls.log"'
reset_state; occupy 20000
check "host: moves the port when it cannot be freed" 'host_port && grep -qx "RESULT 20001" "$WORK/out"'
check "host: touches the old collector only after the access question" \
  '[ "$(grep -n "^configure_access$" "$HOST" | cut -d: -f1)" -lt "$(grep -n "^  prepare_collector_port$" "$HOST" | cut -d: -f1)" ] && [ "$(grep -c "remove_containers palantir-collector" "$HOST")" -eq 1 ]'

exit "$FAILED"
