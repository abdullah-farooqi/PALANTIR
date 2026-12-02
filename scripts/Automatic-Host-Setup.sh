#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# PALANTIR Automatic Host Setup Script (Automatic-Host-Setup.sh)
#
# Configures a target host machine to stream telemetry data to PALANTIR Master.
# Run on any remote/local host machine — NO repo cloning or backend code required!
#
# Works on bare-metal servers, VM hosts (libvirt / Proxmox / LXD / QEMU) and plain
# virtual machines / cloud instances. Optional data sources (Docker, Podman, LXD,
# libvirt ...) are detected on this host, so nothing is mounted that does not exist.
#
# Optional environment variables:
#   PALANTIR_AGENT_TOKEN   skip the access question and use this token (master's AGENT_AUTH_TOKEN)
#   COLLECTOR_IMAGE        use another image (e.g. a locally built one)
#   PROXMOX_API_URL / PROXMOX_API_TOKEN / PROXMOX_INSECURE_TLS=1   Proxmox API (full VM metrics)
#   KUBERNETES_API_URL / KUBERNETES_TOKEN                          Kubernetes pod metrics
#   PCAP_ENABLED=1                                                  Enable rolling packet capture
#   PCAP_INTERFACE / PCAP_SNAPLEN / PCAP_*                          Packet capture settings
#   DRY_RUN=1              only print the docker command
#
# One-liner from any host (pulls published collector image):
#   curl -fsSL https://raw.githubusercontent.com/abdullah-farooqi/PALANTIR/telemetery_immproved_ui/scripts/Automatic-Host-Setup.sh \
#     | sudo env PALANTIR_AGENT_TOKEN=<master-AGENT_AUTH_TOKEN> bash
# ─────────────────────────────────────────────────────────────────────────────
set -e

# Under curl|bash, stdin is the script itself, so questions are read from the terminal on fd 3.
# Never redirect stdin: bash would then read the rest of this script from the keyboard.
# With no terminal, fd 3 is empty and the questions fall back to their defaults.
if [ -t 0 ]; then
  exec 3<&0
elif ! { exec 3</dev/tty; } 2>/dev/null; then
  exec 3</dev/null
fi

GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

DRY_RUN="${DRY_RUN:-0}"
AGENT_TOKEN="${PALANTIR_AGENT_TOKEN:-${AGENT_AUTH_TOKEN:-}}"

# The join code printed by the master setup: it carries the master's VPN address and the keys.
# Where it comes from: PALANTIR_JOIN_CODE, the .palantir-join file (same computer as the master),
# or a paste when asked. It is parsed line by line and checked; it is never executed.
JOIN_MASTER_URL=""; JOIN_ENROLL_TOKEN=""; JOIN_TS_AUTHKEY=""; JOIN_LOCAL_API=""
JOIN_CODE="${PALANTIR_JOIN_CODE:-}"
if [ -z "$JOIN_CODE" ]; then
  for join_file in ".palantir-join" "$(dirname "$0")/../.palantir-join"; do
    if [ -f "$join_file" ]; then JOIN_CODE=$(head -n1 "$join_file"); echo "Using the join file ${join_file}"; break; fi
  done
fi
if [ -z "$JOIN_CODE" ] && [ -z "$AGENT_TOKEN" ] && [ "${PALANTIR_VPN:-on}" != "off" ] && { [ "$EUID" -eq 0 ] || [ "${DRY_RUN:-0}" = "1" ]; }; then
  echo -e "${CYAN}Paste the join code printed by the master setup (it stays hidden), or press Enter to set up by hand:${NC}"
  read -r -s JOIN_CODE <&3 || JOIN_CODE=""
  echo
fi

read_join_code() {
  local code=$1 decoded name value
  code=${code//[[:space:]]/}
  [[ "$code" == PAL1-* ]] && decoded=$(echo "${code#PAL1-}" | base64 -d 2>/dev/null) || return 1
  while IFS='=' read -r name value; do
    case "$name" in
      PALANTIR_MASTER_URL) [[ "$value" =~ ^http://[0-9.]+:[0-9]+$ ]] && JOIN_MASTER_URL=$value || return 1 ;;
      PALANTIR_LOCAL_API) [[ "$value" =~ ^http://127\.0\.0\.1:[0-9]+$ ]] && JOIN_LOCAL_API=$value || return 1 ;;
      PALANTIR_AGENT_TOKEN) [[ "$value" =~ ^[A-Za-z0-9._-]{32,}$ ]] && AGENT_TOKEN=$value || return 1 ;;
      PALANTIR_ENROLL_TOKEN) [[ "$value" =~ ^[A-Za-z0-9._-]{32,}$ ]] && JOIN_ENROLL_TOKEN=$value || return 1 ;;
      PALANTIR_TS_AUTHKEY) [[ -z "$value" || "$value" =~ ^tskey-[A-Za-z0-9_-]+$ ]] && JOIN_TS_AUTHKEY=$value || return 1 ;;
    esac
  done <<< "$decoded"
  [ -n "$JOIN_MASTER_URL" ] && [ -n "$AGENT_TOKEN" ] && [ -n "$JOIN_ENROLL_TOKEN" ]
}
if [ -n "$JOIN_CODE" ]; then
  # A code names its own token, so it wins over one found in the environment or .env.
  AGENT_TOKEN=""
  if ! read_join_code "$JOIN_CODE"; then
    echo -e "${RED}ERROR: that join code is incomplete or damaged. Copy the whole line from the master setup.${NC}"
    exit 1
  fi
  echo -e "${GREEN}✓ Join code accepted (master ${JOIN_MASTER_URL}).${NC}"
fi
TS_AUTHKEY="${PALANTIR_TS_AUTHKEY:-$JOIN_TS_AUTHKEY}"

# If no token is provided in the environment, try to auto-read it from .env in current or parent dirs
if [ -z "$AGENT_TOKEN" ]; then
  for env_file in ".env" "../.env" "$(dirname "$0")/../.env"; do
    if [ -f "$env_file" ]; then
      read_token=$(grep -E "^[[:space:]]*(PALANTIR_AGENT_TOKEN|AGENT_AUTH_TOKEN)=" "$env_file" 2>/dev/null | head -n1 | cut -d'=' -f2- | tr -d '"'\'' ')
      if [ -n "$read_token" ]; then
        AGENT_TOKEN="$read_token"
        break
      fi
    fi
  done
fi

PCAP_ENABLED="${PCAP_ENABLED:-1}"
PCAP_INTERFACE="${PCAP_INTERFACE:-any}"
# Full packets: HTTP headers, files and payload signatures need the whole payload.
PCAP_SNAPLEN="${PCAP_SNAPLEN:-262144}"
# History: short segments, the newest in full and older ones trimmed per connection.
PCAP_ROTATION_SECONDS="${PCAP_ROTATION_SECONDS:-60}"
PCAP_HISTORY_SECONDS="${PCAP_HISTORY_SECONDS:-3600}"
PCAP_FULL_SECONDS="${PCAP_FULL_SECONDS:-300}"
PCAP_TRIM_ENABLED="${PCAP_TRIM_ENABLED:-1}"
PCAP_MAX_SIZE_MB="${PCAP_MAX_SIZE_MB:-50}"
PALANTIR_COLLECTOR_PORT="${PALANTIR_COLLECTOR_PORT:-20000}"
if ! [[ "$PALANTIR_COLLECTOR_PORT" =~ ^[0-9]+$ ]] || [ "$PALANTIR_COLLECTOR_PORT" -lt 1 ] || [ "$PALANTIR_COLLECTOR_PORT" -gt 65535 ]; then
  echo -e "${RED}ERROR: PALANTIR_COLLECTOR_PORT must be a port number.${NC}"
  exit 1
fi
# Optional address reporting to the master after DHCP, Wi-Fi or VPN changes (docs/resilience.md)
PALANTIR_MASTER_URL="${PALANTIR_MASTER_URL:-$JOIN_MASTER_URL}"
PALANTIR_MASTER_CA="${PALANTIR_MASTER_CA:-}"
PALANTIR_ADVERTISE_URL="${PALANTIR_ADVERTISE_URL:-}"
PCAP_FILTER_EXCLUDE="${PCAP_FILTER_EXCLUDE:-port ${PALANTIR_COLLECTOR_PORT} or port 8000}"
PCAP_STORAGE_DIR="${PCAP_AGENT_STORAGE_DIR:-${PCAP_STORAGE_DIR:-/var/lib/palantir-agent/pcap}}"
PCAP_COMPRESSION="${PCAP_COMPRESSION:-zstd}"
PCAP_SNAPSHOT_TTL_SECONDS="${PCAP_SNAPSHOT_TTL_SECONDS:-21600}"
PCAP_MAX_ACTIVE_SNAPSHOTS="${PCAP_MAX_ACTIVE_SNAPSHOTS:-6}"
PCAP_ALERT_SNAPLEN="${PCAP_ALERT_SNAPLEN:-262144}"
PCAP_ALERT_WINDOW_SECONDS="${PCAP_ALERT_WINDOW_SECONDS:-10}"
PCAP_MAX_TOTAL_SIZE_MB="${PCAP_MAX_TOTAL_SIZE_MB:-300}"
PCAP_MAX_PINNED_SIZE_MB="${PCAP_MAX_PINNED_SIZE_MB:-$PCAP_MAX_TOTAL_SIZE_MB}"
CATEGORY_REFRESH_SECONDS="${CATEGORY_REFRESH_SECONDS:-60}"
CATEGORY_TIMEOUT_SECONDS="${CATEGORY_TIMEOUT_SECONDS:-4}"
PROCESS_LIMIT="${PROCESS_LIMIT:-100}"
SOCKET_LIMIT="${SOCKET_LIMIT:-5000}"
ACTIONS_ENABLED="${ACTIONS_ENABLED:-1}"
UNREDACTED_LOGS="${UNREDACTED_LOGS:-0}"

if [[ "$PCAP_ENABLED" != "0" && "$PCAP_ENABLED" != "1" ]]; then
  echo -e "${RED}ERROR: PCAP_ENABLED must be 0 or 1.${NC}"
  exit 1
fi

echo -e "${CYAN}=====================================================${NC}"
echo -e "${CYAN}     PALANTIR Automatic Target Host Setup Script     ${NC}"
echo -e "${CYAN}=====================================================${NC}"

# 1. Require Root / Sudo
if [ "$EUID" -ne 0 ] && [ "$DRY_RUN" != "1" ]; then
  echo -e "${RED}ERROR: Please run this script with sudo or as root:${NC}"
  echo -e "  sudo bash Automatic-Host-Setup.sh"
  exit 1
fi

# 2. Check Docker Installation
DOCKER_USER_UID="${SUDO_UID:-$(id -u)}"
ROOTLESS_DOCKER_SOCKET="/run/user/${DOCKER_USER_UID}/docker.sock"
if [ -S "$ROOTLESS_DOCKER_SOCKET" ]; then
  # Preserve the invoking user's rootless engine when this script was started with sudo.
  export DOCKER_HOST="unix://${ROOTLESS_DOCKER_SOCKET}"
fi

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

if [ "$DRY_RUN" != "1" ]; then
  ensure_docker
fi

# 3. Detect System Environment & Enable Kernel IPv4 Forwarding
IS_VM=0
SYS_TYPE="Physical Bare-Metal Host"
if command -v systemd-detect-virt &>/dev/null && systemd-detect-virt -q; then
  IS_VM=1
  SYS_TYPE="Virtual Machine ($(systemd-detect-virt))"
else
  DMI_PROD=$(cat /sys/class/dmi/id/product_name 2>/dev/null || true)
  DMI_VEND=$(cat /sys/class/dmi/id/sys_vendor 2>/dev/null || true)
  if echo "$DMI_PROD $DMI_VEND" | grep -qiE "kvm|qemu|virtualbox|innotek|vmware|virtual machine"; then
    IS_VM=1
    SYS_TYPE="Virtual Machine (${DMI_PROD:-KVM})"
  elif [ -n "$DMI_PROD" ]; then
    SYS_TYPE="Physical Host ($DMI_VEND $DMI_PROD)"
  fi
fi

if [ "$DRY_RUN" != "1" ]; then
  # Automatically enable IPv4 forwarding (safe on both hosts & VMs, enables cross-network NAT routing)
  if [ "$(sysctl -n net.ipv4.ip_forward 2>/dev/null)" != "1" ]; then
    sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1 || true
    if [ -d /etc/sysctl.d ]; then
      echo "net.ipv4.ip_forward=1" > /etc/sysctl.d/99-palantir-forward.conf 2>/dev/null || true
    fi
  fi

  # If this physical host runs KVM/libvirt VMs (virbr0), allow forwarded traffic to guest VMs
  if [ "$IS_VM" = "0" ] && ip link show virbr0 &>/dev/null; then
    iptables -I FORWARD -o virbr0 -p tcp --dport "$PALANTIR_COLLECTOR_PORT" -j ACCEPT 2>/dev/null || true
    iptables -I FORWARD -i virbr0 -j ACCEPT 2>/dev/null || true
  fi
fi

# 6. Collector image: built from this checkout when the sources are here, otherwise downloaded.
if [ -z "${COLLECTOR_IMAGE:-}" ] && [ "$DRY_RUN" != "1" ] && [ -f "${BASH_SOURCE[0]:-}" ]; then
  AGENT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)/../agent"
  if [ -f "${AGENT_DIR}/Dockerfile" ]; then
    echo -e "${CYAN}Building the collector image from ${AGENT_DIR}...${NC}"
    if ! docker build -t palantir-host-collector:local "$AGENT_DIR" < /dev/null; then
      echo -e "${YELLOW}WARNING: the build failed; using an existing or downloaded image instead.${NC}"
    fi
  fi
fi
if [ -z "${COLLECTOR_IMAGE:-}" ] && docker image inspect palantir-host-collector:local &>/dev/null; then
  COLLECTOR_IMAGE="palantir-host-collector:local"
  echo -e "${GREEN}✓ Using locally built collector image: ${COLLECTOR_IMAGE}${NC}"
else
  COLLECTOR_IMAGE="${COLLECTOR_IMAGE:-abdullahahmadfarooqi/palantir-host-collector:latest}"
  if [ "$DRY_RUN" != "1" ]; then
    echo -e "${CYAN}Checking for collector image updates (${COLLECTOR_IMAGE})...${NC}"
    if PULL_OUTPUT=$(docker pull "${COLLECTOR_IMAGE}" 2>&1); then
      if echo "$PULL_OUTPUT" | grep -iq "Status: Image is up to date"; then
        echo -e "${GREEN}✓ Image is already up to date. Using existing local image.${NC}"
      else
        echo -e "${GREEN}✓ Downloaded updated image layers for ${COLLECTOR_IMAGE}.${NC}"
      fi
    elif docker image inspect "${COLLECTOR_IMAGE}" &> /dev/null; then
      echo -e "${YELLOW}WARNING: Could not pull ${COLLECTOR_IMAGE}; using the image already on this host.${NC}"
    else
      echo -e "${RED}ERROR: Could not pull ${COLLECTOR_IMAGE} and no local copy exists:${NC}"
      echo "$PULL_OUTPUT"
      exit 1
    fi
  fi
fi

# 6b. Who is allowed to talk to / control this host's collector?
#     master  = only the PALANTIR master (it must present the shared AGENT_AUTH_TOKEN)
#     anyone  = no token: anybody who can reach port 20000 can read data AND kill processes
#     With no token and no terminal to ask on, setup stops.
ACCESS_MODE=""

valid_token() { [[ "$1" =~ ^[A-Za-z0-9._-]{32,}$ ]]; }

configure_access() {
  if [ -n "$AGENT_TOKEN" ]; then
    valid_token "$AGENT_TOKEN" || { echo -e "${RED}ERROR: PALANTIR_AGENT_TOKEN must be at least 32 characters (letters, digits, . _ -).${NC}"; exit 1; }
    ACCESS_MODE="master"; return
  fi

  echo -e "\n${CYAN}Who should be allowed to control this host (read data, kill processes, stop containers & VMs)?${NC}"
  echo "  [1] Only my PALANTIR master server  (asks for the master's AGENT_AUTH_TOKEN)  - Recommended"
  echo "  [2] Anyone who can reach this host  (no token: anybody on the network can read data and execute controls)"
  echo "Select option [1/2] (default 1): "
  read -r choice <&3 || choice="1"

  if [ "$choice" = "2" ]; then
    echo -e "${YELLOW}WARNING: with no token, anyone who can reach port ${PALANTIR_COLLECTOR_PORT} can read this host's data, kill processes, and stop containers/VMs.${NC}"
    echo "Type YES to confirm: "
    read -r confirm <&3 || confirm=""
    if [ "$confirm" = "YES" ]; then
      ACCESS_MODE="anyone"; return
    fi
    echo -e "${YELLOW}Not confirmed - using the master-only option instead.${NC}"
  fi

  for _ in 1 2 3; do
    echo "Enter the master's AGENT_AUTH_TOKEN (hidden, same value as on the master server): "
    read -r -s AGENT_TOKEN <&3 || AGENT_TOKEN=""
    echo
    if valid_token "$AGENT_TOKEN"; then ACCESS_MODE="master"; return; fi
    echo -e "${RED}Invalid token: it must be at least 32 characters (letters, digits, . _ -).${NC}"
  done
  echo -e "${RED}No valid token entered. Setup aborted.${NC}"
  exit 1
}

configure_access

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

# 6d. Private VPN. With a join code, this host joins the same VPN as the master.
VPN_ADDRESS=""
VPN_LOCKDOWN=0
REGISTER_API=""
setup_host_vpn() {
  local interactive=0
  ensure_tailscale || return 1
  [ ! -t 3 ] || interactive=1
  connect_vpn "$TS_AUTHKEY" "$interactive" || return 1
  VPN_ADDRESS=$(vpn_ip)
  REGISTER_API=$JOIN_MASTER_URL
  # On the master's own computer the API is reached locally.
  case "$JOIN_MASTER_URL" in
    "http://${VPN_ADDRESS}:"*)
      REGISTER_API=$JOIN_LOCAL_API
      [ "$PALANTIR_MASTER_URL" != "$JOIN_MASTER_URL" ] || PALANTIR_MASTER_URL=$JOIN_LOCAL_API ;;
  esac
  for _ in 1 2 3 4 5 6; do
    if curl -fsS --max-time 8 "${REGISTER_API}/healthz" < /dev/null &> /dev/null; then return 0; fi
    sleep 3
  done
  echo -e "${RED}The master does not answer at ${REGISTER_API}. Is it running, and in the same Tailscale network?${NC}"
  return 1
}
if [ "$DRY_RUN" != "1" ] && [ -n "$JOIN_MASTER_URL" ] && [ "${PALANTIR_VPN:-on}" != "off" ]; then
  echo -e "${CYAN}Connecting to the private VPN...${NC}"
  if ! setup_host_vpn; then
    echo -e "${RED}ERROR: VPN setup failed, so this host cannot join. Nothing running was changed.${NC}"
    echo "Fix the reason above and run this script again (or use PALANTIR_VPN=off to set up by hand)."
    exit 1
  fi
  [ "${PALANTIR_FIREWALL:-on}" = "off" ] || VPN_LOCKDOWN=1
  echo -e "${GREEN}✓ VPN connected: this host is ${VPN_ADDRESS}${NC}"
fi

# 6c. Replace the previous collector and free its port. This comes after the image is downloaded and
#     the access choice is made, so a setup that stops earlier leaves the running collector alone.
prepare_collector_port() {
  local wanted=$PALANTIR_COLLECTOR_PORT moved
  echo -e "${CYAN}Removing any previous PALANTIR collector...${NC}"
  # The native service would take the port back at the next boot, so it is disabled too.
  if systemctl is-active --quiet palantir-collector.service 2>/dev/null; then
    echo "  Disabling the native palantir-collector service (replaced by the container)"
    systemctl disable --now palantir-collector.service >/dev/null 2>&1 || true
  fi
  remove_containers palantir-collector
  port_is_listening "$wanted" || return 0
  echo -e "${YELLOW}Port ${wanted} is busy. Freeing it...${NC}"
  if free_port "$wanted"; then
    echo -e "${GREEN}✓ Port ${wanted} is free.${NC}"
    return 0
  fi
  moved=$(next_free_port "$wanted") || { echo -e "${RED}ERROR: no free port above ${wanted}.${NC}"; exit 1; }
  PALANTIR_COLLECTOR_PORT=$moved
  PORT_MOVED_FROM=$wanted
  # The default capture filter leaves out the collector's own port.
  [ "$PCAP_FILTER_EXCLUDE" != "port ${wanted} or port 8000" ] || PCAP_FILTER_EXCLUDE="port ${moved} or port 8000"
  echo -e "${YELLOW}Port ${wanted} could not be freed, so the collector uses ${moved}.${NC}"
}

PORT_MOVED_FROM=""
if [ "$DRY_RUN" != "1" ]; then
  prepare_collector_port
fi
if [ -n "$VPN_ADDRESS" ]; then
  PALANTIR_ADVERTISE_URL="http://${VPN_ADDRESS}:${PALANTIR_COLLECTOR_PORT}"
fi

# Allow the collector port only over the VPN, this computer and local Docker. It names only that
# port, so it cannot lock out SSH. Applied only after the master was reached over the VPN.
FIREWALL_UNIT=/etc/systemd/system/palantir-firewall.service
FIREWALL_RULES=/etc/palantir/collector-firewall.nft
lock_collector_port() {
  command -v nft &> /dev/null || install_packages nftables || return 1
  mkdir -p "$(dirname "$FIREWALL_RULES")" || return 1
  {
    echo 'table inet palantir'
    echo 'delete table inet palantir'
    echo 'table inet palantir {'
    echo '  chain input {'
    echo '    type filter hook input priority 0; policy accept;'
    echo "    tcp dport ${PALANTIR_COLLECTOR_PORT} iifname { \"lo\", \"tailscale0\", \"docker0\" } accept"
    echo "    tcp dport ${PALANTIR_COLLECTOR_PORT} iifname \"br-*\" accept"
    echo "    tcp dport ${PALANTIR_COLLECTOR_PORT} drop"
    echo '  }'
    echo '}'
  } > "$FIREWALL_RULES" || return 1
  {
    echo '[Unit]'
    echo 'Description=PALANTIR: collector port reachable only over the VPN and local Docker'
    echo 'After=nftables.service'
    echo
    echo '[Service]'
    echo 'Type=oneshot'
    echo "ExecStart=nft -f ${FIREWALL_RULES}"
    echo 'RemainAfterExit=yes'
    echo
    echo '[Install]'
    echo 'WantedBy=multi-user.target'
  } > "$FIREWALL_UNIT" || return 1
  systemctl daemon-reload && systemctl enable palantir-firewall.service &> /dev/null && systemctl restart palantir-firewall.service
}
unlock_collector_port() {
  [ -f "$FIREWALL_UNIT" ] || return 0
  echo "Removing the earlier VPN-only firewall rule..."
  systemctl disable --now palantir-firewall.service &> /dev/null || true
  nft delete table inet palantir &> /dev/null || true
  rm -f "$FIREWALL_UNIT" "$FIREWALL_RULES"
}

if [ "$VPN_LOCKDOWN" = "1" ]; then
  echo -e "${CYAN}Limiting port ${PALANTIR_COLLECTOR_PORT} to the VPN...${NC}"
  if lock_collector_port; then
    echo -e "${GREEN}✓ Port ${PALANTIR_COLLECTOR_PORT} is closed to the ordinary network (kept after reboot).${NC}"
  else
    echo -e "${YELLOW}WARNING: the firewall rule could not be installed; the port stays open to this network.${NC}"
    VPN_LOCKDOWN=0
  fi
elif [ "$DRY_RUN" != "1" ] && [ "${PALANTIR_VPN:-on}" = "off" ]; then
  unlock_collector_port
fi

# Without the VPN, open the port in UFW / firewalld so the master can reach it over the network.
if [ "$DRY_RUN" != "1" ] && [ "$VPN_LOCKDOWN" != "1" ]; then
  if command -v ufw &> /dev/null; then
    if ufw status | grep -q "Status: active"; then
      echo -e "${YELLOW}UFW Firewall detected. Opening port ${PALANTIR_COLLECTOR_PORT}...${NC}"
      ufw allow "${PALANTIR_COLLECTOR_PORT}/tcp" >/dev/null
      echo -e "${GREEN}✓ Firewall port ${PALANTIR_COLLECTOR_PORT} opened.${NC}"
    fi
  fi
  if command -v firewall-cmd &> /dev/null && firewall-cmd --state &> /dev/null; then
    echo -e "${YELLOW}firewalld detected. Opening port ${PALANTIR_COLLECTOR_PORT}...${NC}"
    firewall-cmd --permanent --add-port="${PALANTIR_COLLECTOR_PORT}/tcp" >/dev/null && firewall-cmd --reload >/dev/null
    echo -e "${GREEN}✓ Firewall port ${PALANTIR_COLLECTOR_PORT} opened.${NC}"
  fi
fi

# 7. Detect which optional data sources this host has
#    (a missing bind-mount source would be created as an empty directory, so only real ones are used)
EXTRA_ENV=()
SOURCES_FOUND=()

if [ -S "$ROOTLESS_DOCKER_SOCKET" ]; then
  EXTRA_ENV+=(-e "DOCKER_SOCKET=/host/run/user/${DOCKER_USER_UID}/docker.sock"); SOURCES_FOUND+=("Rootless Docker containers")
elif [ -S /run/docker.sock ] || [ -S /var/run/docker.sock ]; then
  EXTRA_ENV+=(-e DOCKER_SOCKET=/host/run/docker.sock); SOURCES_FOUND+=("Docker containers")
elif [ -S /run/podman/podman.sock ]; then
  EXTRA_ENV+=(-e DOCKER_SOCKET=/host/run/podman/podman.sock); SOURCES_FOUND+=("Podman containers")
fi

if [ -S /var/snap/lxd/common/lxd/unix.socket ]; then
  EXTRA_ENV+=(-e LXD_SOCKET=/host/var/snap/lxd/common/lxd/unix.socket); SOURCES_FOUND+=("LXD (snap)")
elif [ -S /var/lib/lxd/unix.socket ]; then
  EXTRA_ENV+=(-e LXD_SOCKET=/host/var/lib/lxd/unix.socket); SOURCES_FOUND+=("LXD")
elif [ -S /var/lib/incus/unix.socket ]; then
  EXTRA_ENV+=(-e LXD_SOCKET=/host/var/lib/incus/unix.socket); SOURCES_FOUND+=("Incus")
fi

if [ -S /run/libvirt/libvirt-sock ]; then
  SOURCES_FOUND+=("libvirt VMs")
elif [ -S /run/libvirt/virtqemud-sock ]; then
  EXTRA_ENV+=(-e LIBVIRT_SOCKET=/host/run/libvirt/virtqemud-sock); SOURCES_FOUND+=("libvirt VMs (modular daemon)")
fi
[ -d /var/lib/lxc ] && SOURCES_FOUND+=("LXC containers")
if pgrep -f 'qemu-system|/kvm |qemu-kvm' &> /dev/null; then
  SOURCES_FOUND+=("QEMU/KVM guests (Proxmox / plain QEMU)")
fi
[ -S /run/dbus/system_bus_socket ] && SOURCES_FOUND+=("systemd services")
{ [ -d /var/log/journal ] || [ -d /run/log/journal ]; } && SOURCES_FOUND+=("journal logs")

# Kubernetes auto-detection (K3s, MicroK8s, kubeadm, minikube, or kubelet)
if [ -f /etc/rancher/k3s/k3s.yaml ]; then
  SOURCES_FOUND+=("Kubernetes (K3s)")
  EXTRA_ENV+=(-e KUBERNETES_API_URL=https://127.0.0.1:6443)
  K3S_TOKEN=$(grep -E "^\s*token:" /etc/rancher/k3s/k3s.yaml 2>/dev/null | awk '{print $2}' || true)
  [ -z "$K3S_TOKEN" ] || EXTRA_ENV+=(-e "KUBERNETES_TOKEN=${K3S_TOKEN}")
elif [ -f /etc/kubernetes/admin.conf ]; then
  SOURCES_FOUND+=("Kubernetes (admin.conf)")
  K8S_SERVER=$(grep -E "^\s*server:" /etc/kubernetes/admin.conf 2>/dev/null | head -n1 | awk '{print $2}' || true)
  [ -z "$K8S_SERVER" ] || EXTRA_ENV+=(-e "KUBERNETES_API_URL=${K8S_SERVER}")
elif [ -f /var/snap/microk8s/current/credentials/client.config ]; then
  SOURCES_FOUND+=("Kubernetes (MicroK8s)")
elif [ -f "${HOME}/.kube/config" ] || [ -f "/root/.kube/config" ]; then
  K8S_CFG="${HOME}/.kube/config"
  [ -f "$K8S_CFG" ] || K8S_CFG="/root/.kube/config"
  SOURCES_FOUND+=("Kubernetes (kubeconfig)")
  K8S_SERVER=$(grep -E "^\s*server:" "$K8S_CFG" 2>/dev/null | head -n1 | awk '{print $2}' || true)
  [ -z "$K8S_SERVER" ] || EXTRA_ENV+=(-e "KUBERNETES_API_URL=${K8S_SERVER}")
elif pgrep -f 'kubelet|k3s|microk8s|minikube' &>/dev/null; then
  SOURCES_FOUND+=("Kubernetes (kubelet active)")
fi

[ -z "$AGENT_TOKEN" ] || EXTRA_ENV+=(-e "PALANTIR_AGENT_TOKEN=${AGENT_TOKEN}")
[ "$ACCESS_MODE" != "anyone" ] || EXTRA_ENV+=(-e PALANTIR_ALLOW_ANON_KILL=1)
for var in PCAP_ENABLED PCAP_INTERFACE PCAP_SNAPLEN PCAP_ROTATION_SECONDS PCAP_HISTORY_SECONDS PCAP_FULL_SECONDS PCAP_TRIM_ENABLED PCAP_MAX_SIZE_MB PCAP_FILTER_EXCLUDE PCAP_STORAGE_DIR PCAP_COMPRESSION PCAP_SNAPSHOT_TTL_SECONDS PCAP_MAX_ACTIVE_SNAPSHOTS PCAP_ALERT_SNAPLEN PCAP_ALERT_WINDOW_SECONDS PCAP_MAX_TOTAL_SIZE_MB PCAP_MAX_PINNED_SIZE_MB CATEGORY_REFRESH_SECONDS CATEGORY_TIMEOUT_SECONDS PROCESS_LIMIT SOCKET_LIMIT ACTIONS_ENABLED UNREDACTED_LOGS PALANTIR_COLLECTOR_PORT PALANTIR_MASTER_URL PALANTIR_MASTER_CA PALANTIR_ADVERTISE_URL; do
  EXTRA_ENV+=(-e "$var=${!var}")
done
for var in PROXMOX_API_URL PROXMOX_API_TOKEN PROXMOX_CA_CERT PROXMOX_INSECURE_TLS KUBERNETES_API_URL KUBERNETES_TOKEN KUBERNETES_CA_CERT; do
  if [ -n "${!var:-}" ]; then
    EXTRA_ENV+=(-e "$var=${!var}")
    case "$var" in PROXMOX_API_URL) SOURCES_FOUND+=("Proxmox API");; KUBERNETES_API_URL) SOURCES_FOUND+=("Kubernetes API");; esac
  fi
done

# SELinux (Fedora / RHEL / Rocky): containers cannot read host files unless label separation is off
SECURITY_OPTS=(--security-opt apparmor=unconfined)
if command -v getenforce &> /dev/null && [ "$(getenforce 2>/dev/null)" = "Enforcing" ]; then
  SECURITY_OPTS+=(--security-opt label=disable)
fi

# 8. Deploy Palantir Host Hardware Collector
#    /:/host:ro,rslave  = the whole host tree read-only (disks, /proc, /sys, /run sockets, /etc, logs)
#    --net=host --pid=host = real host interfaces, sockets and per-process data
#    SYS_PTRACE = read every process' fds / mounts / network;  NET_ADMIN = read the firewall ruleset
build_run_args() {
  RUN_ARGS=(run -d
    --name palantir-collector
    --restart unless-stopped
    --net=host --pid=host
    --cap-add SYS_PTRACE --cap-add NET_ADMIN --cap-add NET_RAW
    "${SECURITY_OPTS[@]}"
    -v "/:/host:ro${1}"
    -v palantir-collector-state:/var/lib/palantir-agent
    -e HOST_PROC=/host/proc -e HOST_SYS=/host/sys -e HOST_ROOT=/host -e HOST_LOG=/host/var/log
    -e HOME=/tmp
    "${EXTRA_ENV[@]}"
    "${COLLECTOR_IMAGE}"
    uvicorn collector:app --host 0.0.0.0 --port "${PALANTIR_COLLECTOR_PORT}")
}

if [ "$DRY_RUN" = "1" ]; then
  build_run_args ",rslave"
  echo "docker ${RUN_ARGS[*]}"
  exit 0
fi

echo -e "${CYAN}Deploying Palantir Hardware Collector (Port ${PALANTIR_COLLECTOR_PORT})...${NC}"
build_run_args ",rslave"
if ! RUN_OUTPUT=$(docker "${RUN_ARGS[@]}" 2>&1); then
  if echo "$RUN_OUTPUT" | grep -qi "shared or slave"; then
    echo -e "${YELLOW}Root mount is not shared on this host; using a plain read-only mount.${NC}"
    docker rm -f palantir-collector &> /dev/null || true
    build_run_args ""
    docker "${RUN_ARGS[@]}" > /dev/null
  else
    echo -e "${RED}ERROR: could not start the collector:${NC}\n${RUN_OUTPUT}"
    exit 1
  fi
fi

# 9. Wait until the collector answers
HEALTHY=0
for _ in $(seq 1 25); do
  if curl -fsS --max-time 2 http://127.0.0.1:${PALANTIR_COLLECTOR_PORT}/healthz &> /dev/null; then HEALTHY=1; break; fi
  sleep 1
done

# 11. Add this host to the master (restricted enrollment token; it can only add hosts).
REGISTERED=""
register_with_master() {
  local name body response code attempt
  name=$(uname -n | tr -c 'A-Za-z0-9_.\n-' '-' | cut -c1-60)
  body="{\"hostname\":\"${name}\",\"os_type\":\"linux\",\"collector_url\":\"${PALANTIR_ADVERTISE_URL}\"}"
  response=$(mktemp)
  for attempt in 1 2 3 4 5; do
    # The token goes in on stdin, so it never shows in the process list.
    code=$(echo "header = \"Authorization: Bearer ${JOIN_ENROLL_TOKEN}\"" |
      curl -sS -K - -o "$response" -w '%{http_code}' --max-time 30 -H 'Content-Type: application/json' \
        --data "$body" "${REGISTER_API}/api/v1/nodes" 2>/dev/null) || code=000
    case "$code" in
      200|201) REGISTERED="yes"; echo -e "${GREEN}✓ '${name}' is registered on the master at ${PALANTIR_ADVERTISE_URL}.${NC}"; break ;;
      409) REGISTERED="exists"
        echo -e "${YELLOW}The master already has a host named '${name}' with another address. A host it already knows is${NC}"
        echo -e "${YELLOW}updated by the collector itself within about 2 minutes. If it does not change, delete that${NC}"
        echo -e "${YELLOW}entry in the UI and run this script again.${NC}"
        break ;;
      *) echo "  Registration attempt ${attempt} failed (HTTP ${code}); retrying..."; sleep 5 ;;
    esac
  done
  [ -n "$REGISTERED" ] || echo -e "${RED}Could not register: $(head -c 300 "$response")${NC}"
  rm -f "$response"
  [ -n "$REGISTERED" ]
}
REGISTER_FAILED=0
if [ -n "$VPN_ADDRESS" ] && [ "$HEALTHY" = "1" ]; then
  register_with_master || REGISTER_FAILED=1
fi

# 10. Determine Host IP (Detecting Ethernet / Wi-Fi)
GET_IP() {
  local ip=""
  # Source address of the route to the internet (field after "src")
  ip=$(ip route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i <= NF; i++) if ($i == "src") { print $(i + 1); exit }}')
  if [ -z "$ip" ]; then
    # Fallback to hostname -I first IPv4
    ip=$(hostname -I 2>/dev/null | awk '{print $1}')
  fi
  echo "$ip"
}

HOST_IP=$(GET_IP)
IFACE=$(ip route get 1.1.1.1 2>/dev/null | awk '{for (i = 1; i <= NF; i++) if ($i == "dev") { print $(i + 1); exit }}')

echo -e "\n${GREEN}=====================================================${NC}"
if [ "$HEALTHY" = "1" ]; then
  echo -e "${GREEN}      ✓ PALANTIR HOST SETUP COMPLETED SUCCESSFULLY   ${NC}"
else
  echo -e "${YELLOW}      ! Collector started but is not answering yet    ${NC}"
  echo -e "${YELLOW}        Check: docker logs palantir-collector         ${NC}"
fi
echo -e "${GREEN}=====================================================${NC}"

echo -e "System Environment        : ${CYAN}${SYS_TYPE}${NC}"
if [ "$IS_VM" = "0" ] && ip link show virbr0 &>/dev/null; then
  echo -e "KVM Bridge Detected       : ${YELLOW}virbr0 (Subnet 192.168.122.0/24 forwarding active)${NC}"
fi
if [ -n "$IFACE" ]; then
  echo -e "Network Interface Detected: ${YELLOW}${IFACE}${NC}"
fi
echo -e "Target Host IP Address    : ${CYAN}${HOST_IP}${NC}"
if [ "$IS_VM" = "1" ] && [[ "$HOST_IP" =~ ^(192\.168\.122\.|10\.0\.2\.) ]]; then
  echo -e "${YELLOW}Note: This VM is using internal NAT subnet (${HOST_IP}).${NC}"
  echo -e "If Master Server is on a separate PC, simply run on Master Server:"
  echo -e "  ${CYAN}sudo bash scripts/Automatic-VM-Setup-For-NAT.sh${NC}"
fi
if [ ${#SOURCES_FOUND[@]} -gt 0 ]; then
  echo -e "Data sources detected     : ${CYAN}$(IFS=,; echo "${SOURCES_FOUND[*]}" | sed 's/,/, /g')${NC}"
fi
echo -e "Always collected          : CPU, memory, disks, network, processes, sockets"
case "$ACCESS_MODE" in
  master)   echo -e "Access                    : ${GREEN}only the master server (token required) - process control enabled${NC}" ;;
  anyone)   echo -e "Access                    : ${YELLOW}OPEN to anyone who can reach port ${PALANTIR_COLLECTOR_PORT} (read + kill)${NC}" ;;
esac
echo ""

if [ "$REGISTERED" != "" ]; then
  echo -e "VPN address               : ${CYAN}${VPN_ADDRESS}${NC}  (nothing to type in the master UI)"
else
  echo -e "Use these details in your PALANTIR Master UI (${YELLOW}http://localhost:3000${NC}):"
  echo -e "  • ${CYAN}Hostname / Label${NC}: ${YELLOW}server-01${NC} (or your machine name)"
  echo -e "  • ${CYAN}Host IP Address ${NC}: ${YELLOW}${HOST_IP}${NC}"
  if [ -n "$PORT_MOVED_FROM" ]; then
    echo -e "${YELLOW}Port ${PORT_MOVED_FROM} was not available: enter ${HOST_IP}:${PALANTIR_COLLECTOR_PORT} as this host's address on the master.${NC}"
  fi
fi
echo -e "Troubleshooting: curl -s http://127.0.0.1:${PALANTIR_COLLECTOR_PORT}/api/v1/diagnostics"
echo -e "=====================================================\n"
if [ "$REGISTER_FAILED" = "1" ]; then
  exit 1
fi
