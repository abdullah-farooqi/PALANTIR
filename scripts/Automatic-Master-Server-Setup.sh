#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# PALANTIR Automatic Central Master Server Setup Script (Automatic-Master-Server-Setup.sh)
#
# Fully sets up the PALANTIR Central Master Server:
#  - Generates/validates 32-character secrets in .env
#  - Boots PostgreSQL 16, Redis 7, Celery Workers, FastAPI Backend, & Sensors
#  - Brings the database schema up to date (the one-shot "migrate" service runs sql/migrate.sh)
#  - Installs npm dependencies and launches the UI (PALANTIR_UI_MODE=dev, default, or static)
#  - Fully automatic: removes old PALANTIR containers and reuses their ports. A port held by anything
#    else is left alone and the next free port is used (saved to .env). PALANTIR_FREE_PORTS=1 instead
#    stops (never deletes or "kill -9"s) whatever else holds a port.
#  - Run as your normal user, not with sudo.
# ─────────────────────────────────────────────────────────────────────────────
set -e

GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
cd "$REPO_ROOT"

# Under sudo, .env and frontend/node_modules become root-owned and every later run as the user fails.
if [ "$(id -u)" = 0 ] && [ "${PALANTIR_ALLOW_ROOT:-0}" != "1" ]; then
  echo -e "${RED}ERROR: run this script as your normal user, without sudo.${NC}"
  echo -e "If your user cannot run docker yet: ${CYAN}sudo usermod -aG docker \$USER${NC}, then log out and in again."
  echo -e "To run as root anyway (e.g. a root-only server): ${CYAN}PALANTIR_ALLOW_ROOT=1${NC}"
  exit 1
fi

echo -e "${CYAN}=====================================================${NC}"
echo -e "${CYAN}     PALANTIR Central Master Server Setup Script    ${NC}"
echo -e "${CYAN}=====================================================${NC}"

# 1. Check Requirements (Docker & Node.js/npm)
if ! command -v docker &> /dev/null; then
  echo -e "${RED}ERROR: Docker engine is not installed.${NC}"
  echo -e "Please install Docker: https://docs.docker.com/engine/install/"
  exit 1
fi

if ! command -v npm &> /dev/null; then
  echo -e "${RED}ERROR: Node.js / npm is not installed.${NC}"
  echo -e "Please install Node.js (v18+): https://nodejs.org/"
  exit 1
fi

# 2. Helper function to generate 32-character hex secret
generate_secret() {
  if command -v openssl &> /dev/null; then
    openssl rand -hex 16
  else
    head -c 32 /dev/urandom | base64 | tr -dc 'a-zA-Z0-9' | fold -w 32 | head -n 1
  fi
}

# 3. Setup and Populate .env File
echo -e "${CYAN}[1/4] Preparing environment variables and secrets (.env)...${NC}"

# .env holds every secret: it is created private, and an older one readable by others is made private.
if [ ! -f .env ]; then
  echo -e "${YELLOW}Creating fresh .env from template...${NC}"
  (umask 077 && if [ -f .env.example ]; then cp .env.example .env; else touch .env; fi)
  # A new install has no host on the shared agent key, so it never accepts one. An existing .env keeps its value.
  if grep -q '^ALLOW_SHARED_AGENT_TOKEN=' .env; then
    sed -i 's|^ALLOW_SHARED_AGENT_TOKEN=.*|ALLOW_SHARED_AGENT_TOKEN=false|' .env
  else
    echo "ALLOW_SHARED_AGENT_TOKEN=false" >> .env
  fi
fi
chmod 600 .env

# Ensure all required secret tokens are present and at least 32 characters
ensure_env_secret() {
  local var_name=$1
  local default_prefix=$2
  
  if ! grep -q "^${var_name}=" .env || [ -z "$(grep "^${var_name}=" .env | cut -d'=' -f2)" ]; then
    local new_sec
    new_sec="${default_prefix}-$(generate_secret)"
    # Ensure min 32 chars
    while [ ${#new_sec} -lt 32 ]; do
      new_sec="${new_sec}-00"
    done
    if grep -q "^${var_name}=" .env; then
      sed -i "s|^${var_name}=.*|${var_name}=${new_sec}|" .env
    else
      echo "${var_name}=${new_sec}" >> .env
    fi
  fi
}

ensure_env_secret "POSTGRES_PASSWORD" "palantir-db"
ensure_env_secret "REDIS_PASSWORD" "palantir-redis"
ensure_env_secret "PALANTIR_API_READ_TOKEN" "palantir-read"
ensure_env_secret "PALANTIR_API_ADMIN_TOKEN" "palantir-admin"
ensure_env_secret "PALANTIR_API_ENROLL_TOKEN" "palantir-enroll"
ensure_env_secret "AUTHENTIK_SECRET_KEY" "palantir-authentik"
ensure_env_secret "AUTHENTIK_POSTGRES_PASSWORD" "palantir-auth-db"
ensure_env_secret "AGENT_AUTH_TOKEN" "palantir-agent"

# Key that encrypts each host's own key in the database. Made once and never replaced: without it those keys cannot be read.
if ! grep -q '^PALANTIR_DATA_KEY=.\+' .env && command -v openssl >/dev/null 2>&1; then
  DATA_KEY="$(head -c 32 /dev/urandom | base64 | tr '+/' '-_')"  # a Fernet key: url-safe base64 of 32 bytes
  if grep -q '^PALANTIR_DATA_KEY=' .env; then sed -i "s|^PALANTIR_DATA_KEY=.*|PALANTIR_DATA_KEY=${DATA_KEY}|" .env; else echo "PALANTIR_DATA_KEY=${DATA_KEY}" >> .env; fi
  echo -e "${YELLOW}Made PALANTIR_DATA_KEY in .env. Keep a copy of it somewhere safe: without it the stored host keys cannot be read.${NC}"
fi

# The master's Docker network must not overlap the LAN it monitors, or hosts there become unreachable
# from the containers. Pick a free /24 once and keep it in .env.
ensure_env_subnet() {
  grep -q '^PALANTIR_SUBNET=.\+' .env && return 0
  command -v python3 >/dev/null 2>&1 || return 0
  local used chosen
  used=$( { ip -4 route 2>/dev/null | awk '$1 ~ /\//{print $1}'
            docker network ls -q 2>/dev/null | xargs -r docker network inspect --format '{{range .IPAM.Config}}{{.Subnet}} {{end}}' 2>/dev/null | tr ' ' '\n'; } )
  chosen=$(USED="$used" python3 - <<'PY'
import ipaddress, os
used = []
for item in os.environ["USED"].split():
    try: used.append(ipaddress.ip_network(item, strict=False))
    except ValueError: pass
for i in range(77, 77 + 256 * 4):
    candidate = ipaddress.ip_network(f"10.{213 + i // 256}.{i % 256}.0/24")
    if not any(candidate.overlaps(u) for u in used):
        print(candidate); break
PY
  )
  [ -n "$chosen" ] || return 0
  if grep -q '^PALANTIR_SUBNET=' .env; then sed -i "s|^PALANTIR_SUBNET=.*|PALANTIR_SUBNET=${chosen}|" .env; else echo "PALANTIR_SUBNET=${chosen}" >> .env; fi
  echo -e "${GREEN}✓ Master Docker network set to ${chosen} (no overlap with this machine's networks).${NC}"
}
ensure_env_subnet

echo -e "${GREEN}✓ Environment configuration validated.${NC}"

# 4. Master Server ports: conflicts are resolved automatically.
echo -e "${CYAN}[2/4] Checking Master Server ports...${NC}"

# Value of a setting: the environment wins over .env, then the default.
setting() {
  local name=$1 default=$2 value=""
  value="${!name:-}"
  [ -n "${value}" ] || value=$(grep -E "^${name}=" .env 2>/dev/null | tail -n1 | cut -d'=' -f2-)
  printf '%s' "${value:-${default}}"
}

save_setting() {
  local name=$1 value=$2
  if grep -q "^${name}=" .env; then
    sed -i "s|^${name}=.*|${name}=${value}|" .env
  else
    echo "${name}=${value}" >> .env
  fi
  export "${name}=${value}"
}

# Can other machines register? They do it over HTTPS through the "edge" front door; the API itself stays on this machine.
choose_api_access() {
  local answer
  if [ -n "${PALANTIR_API_BIND_IP:-}" ]; then  # given on the command line: the old plain-HTTP way, kept for later runs
    save_setting PALANTIR_API_BIND_IP "${PALANTIR_API_BIND_IP}"
    return 0
  fi
  [ "$(setting PALANTIR_EDGE 0)" != "1" ] || return 0
  [ "$(setting PALANTIR_API_BIND_IP 127.0.0.1)" = "127.0.0.1" ] || return 0
  [ "$(setting PALANTIR_API_BIND_ASKED 0)" != "1" ] && [ -t 0 ] || return 0
  echo -e "Hosts on other computers register through a small HTTPS front door (port $(setting PALANTIR_EDGE_PORT 8444))."
  echo -e "${YELLOW}Everyone on that network can reach the front door. It forwards only enrollment, which needs a token, and signed address reports.${NC}"
  read -r -p "Will other machines connect to this master? [Y/n] " answer || return 0
  case "${answer}" in
    "" | [Yy]*) save_setting PALANTIR_EDGE 1 ;;
  esac
  save_setting PALANTIR_API_BIND_ASKED 1
}
choose_api_access

# >>> port-takeover (identical in both setup scripts; scripts/tests/test_port_conflicts.sh checks that)
# Frees a port without ever using "kill -9" or "fuser -k". PALANTIR's own containers are removed.
# Anything else is left running (the caller moves to a free port) unless PALANTIR_FREE_PORTS=1:
# then it is only stopped, so it can be started again.

# The current Docker engine, plus the rootful one when the current one is a different (rootless) engine.
engines() {
  echo current
  if [ -S /var/run/docker.sock ] && [ -n "${DOCKER_HOST:-}" ] && [ "${DOCKER_HOST}" != "unix:///var/run/docker.sock" ]; then
    echo unix:///var/run/docker.sock
  fi
}

on_engine() {
  local engine=$1
  shift
  if [ "$engine" = current ]; then docker "$@"; else docker -H "$engine" "$@"; fi
}

# Delete containers by exact name, so "name is already in use" cannot happen. Named volumes are kept.
remove_containers() {
  local engine name
  for engine in $(engines); do
    for name in "$@"; do
      on_engine "$engine" rm -f "$name" >/dev/null 2>&1 || true
    done
  done
}

port_is_listening() {
  local port=$1
  if command -v ss &> /dev/null; then
    ss -H -ltn "sport = :${port}" 2>/dev/null | grep -q .
    return
  fi
  if command -v lsof &> /dev/null; then
    lsof -nP -iTCP:"${port}" -sTCP:LISTEN &> /dev/null
    return
  fi
  echo "ERROR: neither 'ss' nor 'lsof' is installed; cannot check port ${port}." >&2
  exit 1
}

next_free_port() {
  local port=$1
  while [ "${port}" -lt 65535 ]; do
    port=$((port + 1))
    port_is_listening "${port}" || { echo "${port}"; return 0; }
  done
  return 1
}

# Root if we have it or sudo needs no password; never prompts.
as_root() {
  if [ "$(id -u)" = 0 ]; then "$@"; else sudo -n "$@" 2>/dev/null; fi
}

listener_pids() {
  local port=$1 listing
  listing=$(ss -H -ltnp "sport = :${port}" 2>/dev/null)
  # Other users' processes are only visible to root.
  case "$listing" in *pid=*) ;; *) listing=$(as_root ss -H -ltnp "sport = :${port}") || listing="" ;; esac
  printf '%s\n' "$listing" | grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -u
}

release_container() {
  local engine=$1 id=$2 name
  name=$(on_engine "$engine" inspect -f '{{.Name}}' "$id" 2>/dev/null) || return 1
  name=${name#/}
  [ -n "$name" ] || return 1
  case "$name" in
    palantir-*)
      echo "  Removing old PALANTIR container: ${name}"
      on_engine "$engine" rm -f "$id" >/dev/null 2>&1 ;;
    *)
      [ "${PALANTIR_FREE_PORTS:-0}" = "1" ] || return 1
      echo "  Stopping container '${name}' (not deleted; start it again with: docker start ${name})"
      on_engine "$engine" stop "$id" >/dev/null 2>&1 ;;
  esac
}

release_process() {
  local pid=$1 name cgroup id engine unit
  name=$(cat "/proc/${pid}/comm" 2>/dev/null) || return 0
  cgroup=$(cat "/proc/${pid}/cgroup" 2>/dev/null)
  # A process inside a container (also with host networking): act on the container, not the process.
  id=$(printf '%s' "$cgroup" | grep -oE '(docker[-/]|libpod-)[0-9a-f]{64}' | grep -oE '[0-9a-f]{64}' | head -n1)
  if [ -n "$id" ]; then
    for engine in $(engines); do release_container "$engine" "$id" && return 0; done
    return 1
  fi
  case "$cgroup" in *kubepods*) echo "  Leaving '${name}' alone: it belongs to Kubernetes."; return 1 ;; esac
  # Stopping one of these would cut off remote access or take every container down with it.
  case "$name" in
    systemd|init|sshd*|dockerd|containerd*|docker-proxy|rootlesskit|rootlessport|slirp4netns|pasta*|passt*|kubelet|k3s*)
      echo "  Leaving protected process '${name}' (pid ${pid}) running."
      return 1 ;;
  esac
  [ "${PALANTIR_FREE_PORTS:-0}" = "1" ] || return 1
  # A system service's main process must be stopped through systemd, or systemd restarts it.
  unit=$(printf '%s\n' "$cgroup" | grep -m1 -E ':/system\.slice/.*\.service$')
  unit=${unit##*/}
  if [ -n "$unit" ] && [ "$(systemctl show -p MainPID --value "$unit" 2>/dev/null)" = "$pid" ]; then
    echo "  Stopping system service ${unit} (start it again with: sudo systemctl start ${unit})"
    as_root systemctl stop "$unit"
    return
  fi
  echo "  Asking '${name}' (pid ${pid}) to exit"
  kill -TERM "$pid" 2>/dev/null || as_root kill -TERM "$pid"
}

# Returns 0 once the port is free.
free_port() {
  local port=$1 engine id pid
  for engine in $(engines); do
    for id in $(on_engine "$engine" ps -q --filter "publish=${port}" 2>/dev/null); do
      release_container "$engine" "$id" || true
    done
  done
  if port_is_listening "$port"; then
    for pid in $(listener_pids "$port"); do release_process "$pid" || true; done
  fi
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    port_is_listening "$port" || return 0
    sleep 1
  done
  return 1
}
# <<< port-takeover

require_port() {
  local variable=$1 default=$2 service_name=$3 port moved
  port=$(setting "${variable}" "${default}")
  if ! [[ "${port}" =~ ^[0-9]+$ ]] || [ "${port}" -lt 1 ] || [ "${port}" -gt 65535 ]; then
    echo -e "${RED}ERROR: ${variable} must be a port number, got '${port}'.${NC}"
    exit 1
  fi
  export "${variable}=${port}"
  port_is_listening "${port}" || return 0
  echo -e "${YELLOW}Port ${port} (${service_name}) is busy. Freeing it...${NC}"
  if free_port "${port}"; then
    echo -e "${GREEN}✓ Port ${port} is free.${NC}"
    return 0
  fi
  moved=$(next_free_port "${port}") || { echo -e "${RED}ERROR: no free port above ${port}.${NC}"; exit 1; }
  save_setting "${variable}" "${moved}"
  echo -e "${YELLOW}Port ${port} could not be freed, so ${service_name} now uses ${moved} (saved to .env).${NC}"
}

MASTER_CONTAINERS=(palantir-backend palantir-postgres palantir-redis palantir-migrate palantir-celery-worker palantir-celery-worker-core palantir-celery-worker-transfer palantir-celery-worker-metrics palantir-celery-beat palantir-ui)

# A network made before PALANTIR_SUBNET existed has another subnet. Compose then recreates it, and that fails
# while containers outside the list below (Authentik, Caddy) are still attached. Take the whole project down
# (volumes are kept) and bring those extra services back once the stack is up.
EXTRA_SERVICES=""
PROJECT_NAME="$(docker compose config --format json 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["name"])' 2>/dev/null || true)"
PROJECT_NETWORK="${PROJECT_NAME:-palantir}_default"
WANT_SUBNET="$(setting PALANTIR_SUBNET "")"
HAVE_SUBNET="$(docker network inspect "$PROJECT_NETWORK" --format '{{range .IPAM.Config}}{{.Subnet}}{{end}}' 2>/dev/null || true)"
if [ -n "$WANT_SUBNET" ] && [ -n "$HAVE_SUBNET" ] && [ "$WANT_SUBNET" != "$HAVE_SUBNET" ]; then
  echo -e "${YELLOW}Docker network ${PROJECT_NETWORK} uses ${HAVE_SUBNET}, but .env asks for ${WANT_SUBNET}. Recreating it...${NC}"
  EXTRA_SERVICES=$(docker compose ps --services --status running 2>/dev/null | { grep -vxE 'backend|celery_worker|celery_beat|postgres|redis|ui' || true; } | tr '\n' ' ')
  docker compose down >/dev/null 2>&1 || true
fi

# Remove the previous PALANTIR stack first, so it never conflicts with itself.
docker compose rm -f -s backend celery_worker celery_beat postgres redis >/dev/null 2>&1 || true
remove_containers "${MASTER_CONTAINERS[@]}"

require_all_ports() {
  require_port PALANTIR_PORT_UI "$(setting PALANTIR_UI_PORT 3000)" "React UI"
  require_port PALANTIR_PORT_API 8000 "FastAPI Backend"
  require_port PALANTIR_PORT_DB 5432 "PostgreSQL"
  require_port PALANTIR_PORT_REDIS 6379 "Redis"
}
require_all_ports

# 5. Pull published images, then start the backend stack
# The image recorded in .env by the last run, unless one is given: rerunning setup never upgrades by surprise.
# Upgrade:     PALANTIR_BACKEND_IMAGE=abdullahahmadfarooqi/palantir-backend:X.Y.Z bash scripts/Automatic-Master-Server-Setup.sh
# Roll back:   PALANTIR_BACKEND_IMAGE="$(sed -n 's/^PALANTIR_BACKEND_IMAGE_PREVIOUS=//p' .env)" bash scripts/Automatic-Master-Server-Setup.sh
BACKEND_IMAGE="$(setting PALANTIR_BACKEND_IMAGE abdullahahmadfarooqi/palantir-backend:latest)"
export PALANTIR_BACKEND_IMAGE="${BACKEND_IMAGE}"

# Saves the exact image (repository@sha256:digest) in .env, and the one it replaces as PALANTIR_BACKEND_IMAGE_PREVIOUS.
# A locally built image has no digest and is left as given.
record_backend_image() {
  local repository=${1%@*} exact current
  case "${repository##*/}" in *:*) repository=${repository%:*} ;; esac
  exact=$(docker image inspect --format '{{range .RepoDigests}}{{println .}}{{end}}' "$1" 2>/dev/null | grep -m1 "^${repository}@sha256:") || return 0
  current=$(grep -E '^PALANTIR_BACKEND_IMAGE=' .env 2>/dev/null | tail -n1 | cut -d'=' -f2-)
  [ "$current" != "$exact" ] || return 0
  [ -z "$current" ] || save_setting PALANTIR_BACKEND_IMAGE_PREVIOUS "$current"
  save_setting PALANTIR_BACKEND_IMAGE "$exact"
  echo -e "${GREEN}✓ Recorded the exact backend image in .env: ${exact}${NC}"
}

echo -e "${CYAN}[3/4] Pulling master images and starting the backend stack...${NC}"
echo -e "Backend image: ${YELLOW}${BACKEND_IMAGE}${NC}"
if docker pull "${BACKEND_IMAGE}"; then
  echo -e "${GREEN}✓ Backend image is ready.${NC}"
else
  echo -e "${YELLOW}WARNING: could not pull ${BACKEND_IMAGE}; docker compose will use whatever is already local.${NC}"
fi
record_backend_image "${BACKEND_IMAGE}"
BACKEND_IMAGE="${PALANTIR_BACKEND_IMAGE}"

# Starts the given services. "Name already in use" and "port already allocated" are repaired and retried automatically.
start_stack() {
  local attempt log conflicts
  log=$(mktemp)
  for attempt in 1 2 3; do
    if docker compose up -d --remove-orphans --pull missing "$@" 2>&1 | tee "$log"; [ "${PIPESTATUS[0]}" -eq 0 ]; then
      rm -f "$log"
      return 0
    fi
    conflicts=$(grep -oE 'container name "/?palantir-[a-z0-9_.-]+"' "$log" | grep -oE 'palantir-[a-z0-9_.-]+' | sort -u)
    if [ -n "$conflicts" ]; then
      echo -e "${YELLOW}Removing conflicting containers (attempt ${attempt})...${NC}"
      # shellcheck disable=SC2086  # one name per word
      remove_containers $conflicts
    elif grep -qiE 'port is already allocated|address already in use|ports are not available' "$log"; then
      echo -e "${YELLOW}A port was taken while starting (attempt ${attempt}); checking ports again...${NC}"
      docker compose rm -f -s "$@" >/dev/null 2>&1 || true
      require_all_ports
    else
      break
    fi
  done
  rm -f "$log"
  if [ "$(docker inspect -f '{{.State.ExitCode}}' palantir-migrate 2>/dev/null || echo 0)" != 0 ]; then
    echo -e "${RED}The database schema update failed. Its output:${NC}"
    docker logs --tail 40 palantir-migrate 2>&1 || true
  fi
  echo -e "${RED}ERROR: the stack could not be started; the reason is shown above.${NC}"
  exit 1
}
# A Docker network whose subnet covers the real LAN swallows every packet to that LAN: the master
# then fails with "Host collector unreachable" although the host answers from the machine itself.
warn_network_overlap() {
  command -v python3 >/dev/null 2>&1 || return 0
  local nets lan out
  nets=$(docker network ls -q 2>/dev/null | xargs docker network inspect --format '{{.Name}} {{range .IPAM.Config}}{{.Subnet}} {{end}}' 2>/dev/null) || return 0
  lan=$(ip -4 route 2>/dev/null | awk '$1 ~ /\// && $0 !~ /docker|br-|veth|virbr|vboxnet|tailscale/ {print $1}')
  [ -n "$nets" ] && [ -n "$lan" ] || return 0
  out=$(NETS="$nets" LAN="$lan" python3 - <<'PY'
import ipaddress, os
lan = [ipaddress.ip_network(x, strict=False) for x in os.environ["LAN"].split()]
for line in os.environ["NETS"].splitlines():
    name, *subnets = line.split()
    for subnet in subnets:
        net = ipaddress.ip_network(subnet, strict=False)
        for l in lan:
            if net.version == l.version and net.overlaps(l):
                print(f"WARNING: Docker network '{name}' ({net}) overlaps your LAN {l}. Containers cannot reach hosts in that range, so registering a host there fails with 'Host collector unreachable'. If the network is unused: docker network rm {name}")
PY
  ) || return 0
  [ -z "$out" ] || echo -e "${YELLOW}${out}${NC}"
}
# The database first: the schema update logs in with the password from .env, which may be newer than the volume's.
start_stack postgres redis
echo -e "${CYAN}Waiting for PostgreSQL database healthcheck...${NC}"
waited=0
until docker exec palantir-postgres pg_isready -U palantir -d palantir &>/dev/null; do
  sleep 2
  waited=$((waited + 2))
  if [ "$waited" -ge 180 ]; then
    echo -e "${RED}ERROR: PostgreSQL was not ready after 3 minutes. Its last log lines:${NC}"
    docker logs --tail 40 palantir-postgres || true
    exit 1
  fi
done

# Synchronize database role password with .env even if volume was initialized previously
POSTGRES_PASS=$(grep "^POSTGRES_PASSWORD=" .env | cut -d'=' -f2)
if [ -n "${POSTGRES_PASS}" ]; then
  docker exec palantir-postgres psql -U palantir -d palantir -c "ALTER USER palantir WITH PASSWORD '${POSTGRES_PASS}';" >/dev/null 2>&1 || true
fi

echo -e "${CYAN}Updating the database schema, then starting the backend and workers...${NC}"
start_stack backend celery_worker celery_beat
warn_network_overlap

# shellcheck disable=SC2086  # one service name per word
[ -z "$EXTRA_SERVICES" ] || docker compose up -d $EXTRA_SERVICES

EDGE_URL="" EDGE_CA_SHA256=""
start_edge() {
  [ "$(setting PALANTIR_EDGE 0)" = "1" ] || return 0
  local host port waited=0
  host="$(setting PALANTIR_EDGE_HOST "")"
  if [ -z "$host" ]; then
    host="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i <= NF; i++) if ($i == "src") { print $(i + 1); exit }}')"
    [ -z "$host" ] || save_setting PALANTIR_EDGE_HOST "$host"
  fi
  port="$(setting PALANTIR_EDGE_PORT 8444)"
  [ -n "$host" ] || { echo -e "${YELLOW}Could not find this machine's network address. Set PALANTIR_EDGE_HOST in .env, then run this script again.${NC}"; return 0; }
  docker compose --profile edge up -d edge >/dev/null 2>&1 || { echo -e "${YELLOW}Could not start the HTTPS front door (docker compose --profile edge up -d edge).${NC}"; return 0; }
  while [ "$waited" -lt 10 ] && [ -z "$EDGE_CA_SHA256" ]; do  # the certificate authority is made when the proxy starts
    EDGE_CA_SHA256="$(docker exec palantir-edge cat /data/caddy/pki/authorities/local/root.crt 2>/dev/null | openssl x509 -noout -fingerprint -sha256 2>/dev/null | sed 's/.*=//; s/://g')"
    [ -n "$EDGE_CA_SHA256" ] || { sleep 1; waited=$((waited + 1)); }
  done
  [ -z "$EDGE_CA_SHA256" ] || EDGE_URL="https://${host}:${port}"
}
start_edge

echo -e "${GREEN}✓ PALANTIR Backend Stack is healthy and running!${NC}"

# 6. Setup and Launch Frontend btop Terminal UI
echo -e "${CYAN}[4/4] Setting up PALANTIR React UI...${NC}"

if [ -d frontend ]; then
  cd frontend
  if [ ! -d node_modules ]; then
    echo -e "${YELLOW}Installing UI npm dependencies...${NC}"
    npm install --quiet
  fi
  # The login front door serves this build, whichever local UI mode is chosen below.
  npm run build --silent || echo -e "${YELLOW}The dashboard build failed: the login front door has nothing to show until 'npm run build' works in frontend/.${NC}"
  
  ENROLL_TOKEN_VALUE="$(cd "$REPO_ROOT" && setting PALANTIR_API_ENROLL_TOKEN "")"
  API_BIND_IP="$(cd "$REPO_ROOT" && setting PALANTIR_API_BIND_IP 127.0.0.1)"
  if [ "${API_BIND_IP}" = "127.0.0.1" ] || [ "${API_BIND_IP}" = "localhost" ]; then
    MASTER_API_HOST=127.0.0.1
  elif [ "${API_BIND_IP}" = "0.0.0.0" ]; then
    MASTER_API_HOST="$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i <= NF; i++) if ($i == "src") { print $(i + 1); exit }}')"
  else
    MASTER_API_HOST="${API_BIND_IP}"
  fi
  MASTER_API_URL="http://${MASTER_API_HOST:-127.0.0.1}:${PALANTIR_PORT_API}"
  HOST_CA_ENV=""
  if [ -n "${EDGE_URL}" ]; then  # hosts register over HTTPS and check the certificate authority by its fingerprint
    MASTER_API_URL="${EDGE_URL}"
    HOST_CA_ENV=" PALANTIR_MASTER_CA_SHA256=${EDGE_CA_SHA256}"
  fi

  echo -e "${GREEN}=====================================================${NC}"
  echo -e "${GREEN}   ✓ PALANTIR MASTER SERVER INITIALIZED SUCCESSFULLY  ${NC}"
  echo -e "${GREEN}=====================================================${NC}"
  echo -e "Master Backend API : ${CYAN}http://localhost:${PALANTIR_PORT_API}${NC} (Swagger: ${YELLOW}http://localhost:${PALANTIR_PORT_API}/docs${NC})"
  echo -e "Master UI Dashboard: ${CYAN}http://localhost:${PALANTIR_PORT_UI}${NC}"
  echo -e "Backend image      : ${YELLOW}${BACKEND_IMAGE}${NC}"
  if [ -n "${ENROLL_TOKEN_VALUE}" ]; then
    echo -e "On each host to monitor, run this one line. The host then registers itself and appears in the UI:"
    echo -e "  ${CYAN}curl -fsSL https://raw.githubusercontent.com/abdullah-farooqi/PALANTIR/main/scripts/Automatic-Host-Setup.sh | env PALANTIR_MASTER_URL=${MASTER_API_URL}${HOST_CA_ENV} PALANTIR_ENROLL_TOKEN=${ENROLL_TOKEN_VALUE} bash${NC}"
    if [ -z "${EDGE_URL}" ] && [ "${MASTER_API_HOST}" = "127.0.0.1" ]; then
      echo -e "${YELLOW}The API only listens on this machine, so only a collector on this machine can register itself.${NC}"
      echo -e "${YELLOW}For other machines, run this once: PALANTIR_EDGE=1 bash scripts/Automatic-Master-Server-Setup.sh${NC}"
    fi
    if [ -z "${EDGE_URL}" ] && [ "${MASTER_API_HOST}" != "127.0.0.1" ]; then
      echo -e "${YELLOW}The API listens on the network over plain HTTP: tokens and captures can be read by anyone on it. Run PALANTIR_EDGE=1 bash scripts/Automatic-Master-Server-Setup.sh, then set PALANTIR_API_BIND_IP=127.0.0.1 in .env, to use HTTPS instead.${NC}"
    fi
  fi
  echo -e "=====================================================\n"
  echo -e "${CYAN}Starting PALANTIR Terminal UI (Admin Mode)...${NC}\n"

  if [ "$(setting PALANTIR_UI_MODE dev)" = "static" ]; then
    # Built files served by the "ui" container: survives reboots without re-running this script.
    PALANTIR_UI_ROLE="admin" npm run build
    cd ..
    PALANTIR_UI_ROLE="admin" docker compose --profile ui up -d ui
    save_setting PALANTIR_UI_ROLE admin
    echo -e "${GREEN}✓ UI running at http://127.0.0.1:${PALANTIR_PORT_UI} and will restart with Docker.${NC}"
  else
    echo -e "${YELLOW}This development UI stops with this terminal. For one that survives reboots: PALANTIR_UI_MODE=static${NC}"
    PALANTIR_UI_ROLE="admin" npm run dev -- --strictPort
  fi
else
  echo -e "${RED}ERROR: 'frontend' directory not found.${NC}"
  exit 1
fi
