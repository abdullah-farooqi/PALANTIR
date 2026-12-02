#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# PALANTIR Automatic Central Master Server Setup Script (Automatic-Master-Server-Setup.sh)
#
# Fully sets up the PALANTIR Central Master Server:
#  - Generates/validates 32-character secrets in .env
#  - Boots PostgreSQL 16, Redis 7, Celery Workers, FastAPI Backend, & Sensors
#  - Applies PostgreSQL initializations & range-partitioned tables
#  - Installs Docker and Tailscale if they are missing, and builds the UI inside Docker
#    (PALANTIR_UI_MODE=dev runs the development server instead; PALANTIR_VPN=off skips the VPN)
#  - Prints one join code; Automatic-Host-Setup.sh uses it to set up and register a host
#  - Fully automatic: removes old PALANTIR containers and frees its ports (never "kill -9"). Other
#    containers and services are only stopped. A port that cannot be freed is replaced by a free one.
#    PALANTIR_FREE_PORTS=0 stops nothing that is not PALANTIR's.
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

echo -e "${CYAN}=====================================================${NC}"
echo -e "${CYAN}     PALANTIR Central Master Server Setup Script    ${NC}"
echo -e "${CYAN}=====================================================${NC}"

# >>> auto-setup (identical in both setup scripts; scripts/tests/test_auto_setup.sh checks that)
# Installs what is missing and joins the private VPN. Installers read from /dev/null: under
# "curl ... | bash" standard input is the rest of this script.

need_root() {
  if [ "$(id -u)" = 0 ]; then "$@"; else sudo "$@"; fi
}

# install_packages <package>...  (use names that are the same on every distribution)
install_packages() {
  echo "  Installing: $*"
  if command -v pacman &> /dev/null; then
    need_root pacman -S --needed --noconfirm "$@" < /dev/null
  elif command -v apt-get &> /dev/null; then
    need_root apt-get update -qq < /dev/null
    need_root env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@" < /dev/null
  elif command -v dnf &> /dev/null; then
    need_root dnf install -y "$@" < /dev/null
  elif command -v zypper &> /dev/null; then
    need_root zypper --non-interactive install "$@" < /dev/null
  else
    echo "ERROR: no supported package manager. Install these yourself: $*"
    return 1
  fi
}

# Download a vendor's installer completely before running it, so a cut connection cannot run half of it.
run_vendor_installer() {
  local url=$1 file status=0
  file=$(mktemp)
  if curl -fsSL "$url" -o "$file" < /dev/null; then need_root sh "$file" < /dev/null || status=$?; else status=1; fi
  rm -f "$file"
  return "$status"
}

ensure_docker() {
  command -v curl &> /dev/null || install_packages curl
  if ! command -v docker &> /dev/null; then
    echo "Docker is not installed. Installing it..."
    if command -v pacman &> /dev/null; then
      install_packages docker docker-compose
    else
      run_vendor_installer https://get.docker.com
    fi
  fi
  if ! docker info &> /dev/null; then
    need_root systemctl enable --now docker < /dev/null || true
    sleep 2
  fi
  # A new installation lets only root use Docker: go through sudo instead of changing user groups.
  if ! docker info &> /dev/null; then
    DOCKER_BIN=$(command -v docker)
    if [ "$(id -u)" != 0 ] && sudo "$DOCKER_BIN" info &> /dev/null; then
      docker() { sudo "$DOCKER_BIN" "$@"; }
    else
      echo "ERROR: Docker is installed but its service is not answering. Check: systemctl status docker"
      return 1
    fi
  fi
}

# This machine's Tailscale address; empty unless the VPN is connected.
vpn_ip() {
  command -v tailscale &> /dev/null || return 0
  tailscale status &> /dev/null || return 0
  tailscale ip -4 2>/dev/null | head -n1
}

ensure_tailscale() {
  command -v curl &> /dev/null || install_packages curl
  if ! command -v tailscale &> /dev/null; then
    echo "Installing Tailscale (private VPN)..."
    if command -v pacman &> /dev/null; then
      install_packages tailscale
    else
      run_vendor_installer https://tailscale.com/install.sh
    fi
  fi
  need_root systemctl enable --now tailscaled < /dev/null
}

# connect_vpn <auth key or empty> <1 if a person can open a sign-in link>
connect_vpn() {
  local key=$1 interactive=$2 keyfile status=0
  [ -z "$(vpn_ip)" ] || return 0
  if [ -n "$key" ]; then
    # Passed in a private file, so the key never shows in the process list.
    keyfile=$(mktemp)
    chmod 600 "$keyfile"
    echo "$key" > "$keyfile"
    need_root tailscale up --auth-key="file:${keyfile}" --accept-dns=false --timeout=60s < /dev/null || status=$?
    rm -f "$keyfile"
  elif [ "$interactive" = "1" ]; then
    echo "Open the link below in any browser and sign in. Setup continues by itself."
    need_root tailscale up --accept-dns=false --timeout=600s < /dev/null || status=$?
  else
    echo "No Tailscale auth key and no terminal to show a sign-in link."
    return 1
  fi
  [ "$status" -eq 0 ] || return "$status"
  for _ in 1 2 3 4 5 6 7 8 9 10; do
    [ -z "$(vpn_ip)" ] || return 0
    sleep 1
  done
  return 1
}
# <<< auto-setup

# 1. Docker (installed automatically if missing). The UI is built inside Docker, so Node.js is not needed.
ensure_docker
# The Compose add-on's package name depends on where Docker came from.
for package in docker-compose-plugin docker-compose-v2 docker-compose; do
  docker compose version &> /dev/null && break
  install_packages "$package" || true
done
docker compose version &> /dev/null || { echo -e "${RED}ERROR: 'docker compose' is not available.${NC}"; exit 1; }
command -v ss &> /dev/null || command -v lsof &> /dev/null || install_packages iproute2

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

if [ ! -f .env ]; then
  echo -e "${YELLOW}Creating fresh .env from template...${NC}"
  if [ -f .env.example ]; then
    cp .env.example .env
  else
    touch .env
  fi
fi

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
ensure_env_secret "PALANTIR_WEBHOOK_SECRET" "palantir-webhook"
ensure_env_secret "PALANTIR_API_READ_TOKEN" "palantir-read"
ensure_env_secret "PALANTIR_API_ADMIN_TOKEN" "palantir-admin"
ensure_env_secret "PALANTIR_API_ENROLL_TOKEN" "palantir-enroll"
ensure_env_secret "AUTHENTIK_SECRET_KEY" "palantir-authentik"
ensure_env_secret "AUTHENTIK_POSTGRES_PASSWORD" "palantir-auth-db"
ensure_env_secret "AGENT_AUTH_TOKEN" "palantir-agent"
chmod 600 .env

echo -e "${GREEN}✓ Environment configuration validated.${NC}"

# 4. Master Server ports: conflicts are resolved automatically.
echo -e "${CYAN}[2/4] Checking Master Server ports...${NC}"

# Value of a setting: the environment wins over .env, then the default.
setting() {
  local name=$1 default=$2 value=""
  value="${!name:-}"
  [ -n "${value}" ] || value=$(grep -E "^${name}=" .env 2>/dev/null | tail -n1 | cut -d'=' -f2-)
  echo -n "${value:-${default}}"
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

# >>> port-takeover (identical in both setup scripts; scripts/tests/test_port_conflicts.sh checks that)
# Frees a port without ever using "kill -9" or "fuser -k". PALANTIR's own containers are removed;
# anything else is only stopped, so it can be started again. PALANTIR_FREE_PORTS=0 stops nothing else.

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
  echo "$listing" | grep -oE 'pid=[0-9]+' | cut -d= -f2 | sort -u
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
      [ "${PALANTIR_FREE_PORTS:-1}" = "1" ] || return 1
      echo "  Stopping container '${name}' (not deleted; start it again with: docker start ${name})"
      on_engine "$engine" stop "$id" >/dev/null 2>&1 ;;
  esac
}

release_process() {
  local pid=$1 name cgroup id engine unit
  name=$(cat "/proc/${pid}/comm" 2>/dev/null) || return 0
  cgroup=$(cat "/proc/${pid}/cgroup" 2>/dev/null)
  # A process inside a container (also with host networking): act on the container, not the process.
  id=$(echo "$cgroup" | grep -oE '(docker[-/]|libpod-)[0-9a-f]{64}' | grep -oE '[0-9a-f]{64}' | head -n1)
  if [ -n "$id" ]; then
    for engine in $(engines); do release_container "$engine" "$id" && return 0; done
    return 1
  fi
  case "$cgroup" in *kubepods*) echo "  Leaving '${name}' alone: it belongs to Kubernetes."; return 1 ;; esac
  # Stopping one of these would cut off remote access or take every container down with it.
  case "$name" in
    systemd|init|sshd*|tailscaled|dockerd|containerd*|docker-proxy|rootlesskit|rootlessport|slirp4netns|pasta*|passt*|kubelet|k3s*)
      echo "  Leaving protected process '${name}' (pid ${pid}) running."
      return 1 ;;
  esac
  [ "${PALANTIR_FREE_PORTS:-1}" = "1" ] || return 1
  # A system service's main process must be stopped through systemd, or systemd restarts it.
  unit=$(echo "$cgroup" | grep -m1 -E ':/system\.slice/.*\.service$')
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

MASTER_CONTAINERS=(palantir-backend palantir-postgres palantir-redis palantir-celery-worker palantir-celery-beat palantir-ui)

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
BACKEND_IMAGE="${PALANTIR_BACKEND_IMAGE:-abdullahahmadfarooqi/palantir-backend:latest}"
export PALANTIR_BACKEND_IMAGE="${BACKEND_IMAGE}"

echo -e "${CYAN}[3/4] Pulling master images and starting the backend stack...${NC}"
echo -e "Backend image: ${YELLOW}${BACKEND_IMAGE}${NC}"
if docker pull "${BACKEND_IMAGE}"; then
  echo -e "${GREEN}✓ Backend image is ready.${NC}"
else
  echo -e "${YELLOW}WARNING: could not pull ${BACKEND_IMAGE}; docker compose will use whatever is already local.${NC}"
fi

# "Name already in use" and "port already allocated" are repaired and retried automatically.
start_stack() {
  local attempt log conflicts
  log=$(mktemp)
  for attempt in 1 2 3; do
    remove_containers "${MASTER_CONTAINERS[@]}"
    if docker compose up -d --force-recreate --remove-orphans --pull missing backend celery_worker celery_beat postgres redis 2>&1 | tee "$log"; [ "${PIPESTATUS[0]}" -eq 0 ]; then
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
      docker compose rm -f -s backend celery_worker celery_beat postgres redis >/dev/null 2>&1 || true
      remove_containers "${MASTER_CONTAINERS[@]}"
      require_all_ports
    else
      break
    fi
  done
  rm -f "$log"
  echo -e "${RED}ERROR: the stack could not be started; the reason is shown above.${NC}"
  exit 1
}
start_stack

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

echo -e "${CYAN}Initializing PostgreSQL schema & partitioned tables...${NC}"
docker exec -i palantir-postgres psql -U palantir -d palantir < sql/init.sql >/dev/null

if [ -d sql/migrations ]; then
  echo -e "${CYAN}Applying additive SQL migrations...${NC}"
  for migration in sql/migrations/*.sql; do
    [ -f "$migration" ] || continue
    echo -e "  • $(basename "$migration")"
    docker exec -i palantir-postgres psql -U palantir -d palantir < "$migration" >/dev/null
  done
fi

echo -e "${GREEN}✓ PALANTIR Backend Stack is healthy and running!${NC}"

# 5b. Private VPN: encrypted, works on networks that block devices from each other, and every
#     host keeps one address. PALANTIR_VPN=off skips it (hosts are then added by hand).
JOIN_CODE=""
VPN_ADDRESS=""
setup_vpn() {
  local key interactive=0 join_port join_file="${REPO_ROOT}/.palantir-join"
  if [ "$(setting PALANTIR_VPN on)" = "off" ]; then
    echo -e "${YELLOW}VPN skipped (PALANTIR_VPN=off).${NC}"
    rm -f "$join_file"
    return 0
  fi
  echo -e "${CYAN}Setting up the private VPN (Tailscale)...${NC}"
  [ ! -t 0 ] || interactive=1
  ensure_tailscale || return 1
  key=$(setting PALANTIR_TS_AUTHKEY "")
  if [ -z "$key" ] && [ "$interactive" = "1" ]; then
    echo "A reusable Tailscale auth key lets this server and every host join with no sign-in."
    echo "Create it once at: https://login.tailscale.com/admin/settings/keys  (turn on 'Reusable')"
    echo "Paste the key (it stays hidden), or press Enter to continue without one:"
    read -r -s key || key=""
    echo
    if [ -n "$key" ]; then
      if [[ "$key" =~ ^tskey-[A-Za-z0-9_-]+$ ]]; then
        save_setting PALANTIR_TS_AUTHKEY "$key"
        echo -e "${GREEN}✓ Auth key saved in .env. You will not be asked again.${NC}"
      else
        echo -e "${YELLOW}That is not a Tailscale auth key (it starts with tskey-). Ignored.${NC}"
        key=""
      fi
    fi
  fi
  connect_vpn "$key" "$interactive" || return 1
  VPN_ADDRESS=$(vpn_ip)

  # Only VPN members can reach this; the API itself stays on 127.0.0.1 and still needs its tokens.
  # Its own port, so it never collides with the ports this script frees. The UI is never shared.
  join_port=$(setting PALANTIR_JOIN_PORT 8765)
  need_root tailscale serve --bg "--tcp=${join_port}" "tcp://127.0.0.1:${PALANTIR_PORT_API}" < /dev/null > /dev/null || return 1

  JOIN_CODE="PAL1-$({
    echo "PALANTIR_MASTER_URL=http://${VPN_ADDRESS}:${join_port}"
    echo "PALANTIR_AGENT_TOKEN=$(setting AGENT_AUTH_TOKEN "")"
    echo "PALANTIR_ENROLL_TOKEN=$(setting PALANTIR_API_ENROLL_TOKEN "")"
    echo "PALANTIR_TS_AUTHKEY=${key}"
    echo "PALANTIR_LOCAL_API=http://127.0.0.1:${PALANTIR_PORT_API}"
  } | base64 | tr -d '\n')"
  # A host setup run on this same computer reads the file, so nothing has to be pasted.
  rm -f "$join_file"
  ( umask 077; echo "$JOIN_CODE" > "$join_file" )
  echo -e "${GREEN}✓ VPN connected: this server is ${VPN_ADDRESS}${NC}"
}
if ! setup_vpn; then
  JOIN_CODE=""
  echo -e "${YELLOW}WARNING: the VPN is not set up, so hosts cannot join automatically. The reason is above;${NC}"
  echo -e "${YELLOW}         fix it and run this script again. PALANTIR itself keeps working on this computer.${NC}"
fi

# 6. The UI. "static" (default) is built in Docker and restarts with it; "dev" is for UI development.
echo -e "${CYAN}[4/4] Setting up PALANTIR React UI...${NC}"
UI_MODE=$(setting PALANTIR_UI_MODE static)
if [ "$UI_MODE" = "dev" ]; then
  command -v npm &> /dev/null || install_packages nodejs npm
  [ -d frontend/node_modules ] || ( cd frontend && npm install --quiet )
else
  docker build --build-arg PALANTIR_UI_ROLE=admin -t palantir-ui:local ./frontend < /dev/null
  PALANTIR_UI_ROLE="admin" docker compose --profile ui up -d --no-build --force-recreate ui
  save_setting PALANTIR_UI_ROLE admin
fi

echo -e "${GREEN}=====================================================${NC}"
echo -e "${GREEN}   ✓ PALANTIR MASTER SERVER INITIALIZED SUCCESSFULLY  ${NC}"
echo -e "${GREEN}=====================================================${NC}"
echo -e "Master Backend API : ${CYAN}http://localhost:${PALANTIR_PORT_API}${NC} (Swagger: ${YELLOW}http://localhost:${PALANTIR_PORT_API}/docs${NC})"
echo -e "Master UI Dashboard: ${CYAN}http://localhost:${PALANTIR_PORT_UI}${NC}"
echo -e "Backend image      : ${YELLOW}${BACKEND_IMAGE}${NC}"
if [ -n "$JOIN_CODE" ]; then
  echo -e "\n${CYAN}ADD A HOST${NC}"
  echo "On this computer, just run:   sudo bash scripts/Automatic-Host-Setup.sh"
  echo "On any other computer: copy scripts/Automatic-Host-Setup.sh there, run it with sudo,"
  echo "and paste this join code when asked. It installs everything and registers itself."
  echo
  echo "$JOIN_CODE"
  echo
  echo -e "${YELLOW}The join code contains secret keys. Share it only with hosts you are adding.${NC}"
else
  echo -e "Host collector token (AGENT_AUTH_TOKEN) is in .env. On each host run:  sudo bash Automatic-Host-Setup.sh"
fi
echo -e "=====================================================\n"

if [ "$UI_MODE" = "dev" ]; then
  echo -e "${YELLOW}Starting the development UI; it stops with this terminal.${NC}"
  cd frontend
  PALANTIR_UI_ROLE="admin" npm run dev -- --strictPort
else
  echo -e "${GREEN}✓ UI running at http://127.0.0.1:${PALANTIR_PORT_UI}. It restarts with Docker; you can close this terminal.${NC}"
fi
