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
#   PALANTIR_AGENT_TOKEN   skip the access question and use this key. Not needed with the two below: the host
#                          then makes a key of its own and keeps it in ~/.config/palantir
#   PALANTIR_MASTER_URL    the master API (e.g. http://192.168.1.10:8000): turns on the address heartbeat
#   PALANTIR_ENROLL_TOKEN  with PALANTIR_MASTER_URL: register this host on the master automatically
#                          (the master's PALANTIR_API_ENROLL_TOKEN; it cannot change another host's record)
#   PALANTIR_ADVERTISE_URL the address the master should use for this collector (NAT / port forwards)
#   COLLECTOR_IMAGE        use another image (e.g. a locally built one)
#   COLLECTOR_CPUS / COLLECTOR_MEMORY   the collector's CPU and memory limits (default 1 CPU, 512m)
#   PROXMOX_API_URL / PROXMOX_API_TOKEN / PROXMOX_INSECURE_TLS=1   Proxmox API (full VM metrics)
#   KUBERNETES_API_URL / KUBERNETES_TOKEN                          Kubernetes pod metrics
#   PCAP_ENABLED=1                                                  Enable rolling packet capture
#   PCAP_INTERFACE / PCAP_SNAPLEN / PCAP_*                          Packet capture settings
#   DRY_RUN=1              only print the docker command
#
# Runs as your normal user, without sudo. It only needs permission to use Docker (the "docker" group, or rootless
# Docker). The few extras that need root (kernel IPv4 forwarding, a firewall rule, stopping an old system service)
# are done when passwordless sudo is available and skipped, with a note, when it is not.
#
# One-liner from any host (the master setup prints it with every value filled in):
#   curl -fsSL https://raw.githubusercontent.com/abdullah-farooqi/PALANTIR/main/scripts/Automatic-Host-Setup.sh \
#     | env PALANTIR_MASTER_URL=<url> PALANTIR_ENROLL_TOKEN=<token> bash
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

# Root if we have it or sudo needs no password; never prompts. (The port-handling block below has its own
# identical copy, because that block is kept the same in both setup scripts.)
try_as_root() {
  if [ "$(id -u)" = 0 ]; then "$@"; else sudo -n "$@" 2>/dev/null; fi
}

DRY_RUN="${DRY_RUN:-0}"
AGENT_TOKEN="${PALANTIR_AGENT_TOKEN:-${AGENT_AUTH_TOKEN:-}}"

# If no token is provided in the environment, try to auto-read it from .env in current or parent dirs
if [ -z "$AGENT_TOKEN" ] && [ -z "${PALANTIR_ENROLL_TOKEN:-}" ]; then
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
PCAP_HISTORY_SECONDS="${PCAP_HISTORY_SECONDS:-900}"
PCAP_FULL_SECONDS="${PCAP_FULL_SECONDS:-$PCAP_HISTORY_SECONDS}"
PCAP_TRIM_ENABLED="${PCAP_TRIM_ENABLED:-1}"
PCAP_MAX_SIZE_MB="${PCAP_MAX_SIZE_MB:-50}"
PALANTIR_COLLECTOR_PORT="${PALANTIR_COLLECTOR_PORT:-20000}"
if ! [[ "$PALANTIR_COLLECTOR_PORT" =~ ^[0-9]+$ ]] || [ "$PALANTIR_COLLECTOR_PORT" -lt 1 ] || [ "$PALANTIR_COLLECTOR_PORT" -gt 65535 ]; then
  echo -e "${RED}ERROR: PALANTIR_COLLECTOR_PORT must be a port number.${NC}"
  exit 1
fi
# Optional address reporting to the master after DHCP, Wi-Fi or VPN changes (docs/resilience.md)
PALANTIR_MASTER_URL="${PALANTIR_MASTER_URL:-}"
PALANTIR_MASTER_CA="${PALANTIR_MASTER_CA:-}"
PALANTIR_ADVERTISE_URL="${PALANTIR_ADVERTISE_URL:-}"
PALANTIR_ENROLL_TOKEN="${PALANTIR_ENROLL_TOKEN:-}"
PALANTIR_MASTER_CA_SHA256="${PALANTIR_MASTER_CA_SHA256:-}"
CURL_CA=()    # --cacert for the calls to the master
CA_MOUNT=()   # the certificate authority file, for the collector's own address reports

# A master that speaks HTTPS with its own certificate authority: take that authority's certificate only if its
# fingerprint is the one the master printed, so another machine on the network cannot stand in for the master.
fetch_master_ca() {
  local dir="${HOME:-/root}/.config/palantir" want got file
  want=$(printf '%s' "$PALANTIR_MASTER_CA_SHA256" | tr -d ':' | tr 'a-f' 'A-F')
  file="${dir}/master-ca-${want:0:16}.crt"
  if [ ! -s "$file" ]; then
    (umask 077 && mkdir -p "$dir") || { echo -e "${RED}ERROR: cannot create ${dir}.${NC}"; exit 1; }
    # -k only for this one call: the answer is accepted or thrown away by its fingerprint, not by trust in the network
    (umask 077 && curl -sSk --max-time 20 -o "${file}.part" "${PALANTIR_MASTER_URL%/}/palantir-ca.crt" 2>/dev/null) \
      || { echo -e "${RED}ERROR: could not fetch the master's certificate authority from ${PALANTIR_MASTER_URL}.${NC}"; exit 1; }
    got=$(openssl x509 -noout -fingerprint -sha256 -in "${file}.part" 2>/dev/null | sed 's/.*=//; s/://g')
    if [ "$got" != "$want" ]; then
      rm -f "${file}.part"
      echo -e "${RED}ERROR: the certificate authority at ${PALANTIR_MASTER_URL} does not have the fingerprint you gave. Another machine may be answering for the master. Nothing was sent.${NC}"
      exit 1
    fi
    mv "${file}.part" "$file"
  fi
  PALANTIR_MASTER_CA="$file"
}
case "$PALANTIR_MASTER_URL" in
  https://*)
    if [ -z "$PALANTIR_MASTER_CA" ] && [ -n "$PALANTIR_MASTER_CA_SHA256" ] && [ "${DRY_RUN:-0}" != "1" ]; then fetch_master_ca; fi
    if [ -n "$PALANTIR_MASTER_CA" ] && [ -f "$PALANTIR_MASTER_CA" ]; then
      CURL_CA=(--cacert "$PALANTIR_MASTER_CA")
      CA_MOUNT=(-v "$PALANTIR_MASTER_CA:/etc/palantir/master-ca.crt:ro")
    fi ;;
  http://127.0.0.1* | http://localhost* | "") ;;
  http://*)
    echo -e "${YELLOW}WARNING: ${PALANTIR_MASTER_URL} is plain HTTP: the enroll token and this host's address reports can be read by anyone on the network. Use the https:// line the master prints.${NC}" ;;
esac
# Empty: the collector leaves out its own port and its calls to PALANTIR_MASTER_URL by itself.
PCAP_FILTER_EXCLUDE="${PCAP_FILTER_EXCLUDE:-}"
PCAP_STORAGE_DIR="${PCAP_AGENT_STORAGE_DIR:-${PCAP_STORAGE_DIR:-/var/lib/palantir-agent/pcap}}"
PCAP_COMPRESSION="${PCAP_COMPRESSION:-zstd}"
PCAP_SNAPSHOT_TTL_SECONDS="${PCAP_SNAPSHOT_TTL_SECONDS:-21600}"
PCAP_MAX_ACTIVE_SNAPSHOTS="${PCAP_MAX_ACTIVE_SNAPSHOTS:-6}"
PCAP_ALERT_SNAPLEN="${PCAP_ALERT_SNAPLEN:-262144}"
PCAP_ALERT_WINDOW_SECONDS="${PCAP_ALERT_WINDOW_SECONDS:-10}"
PCAP_MAX_TOTAL_SIZE_MB="${PCAP_MAX_TOTAL_SIZE_MB:-300}"
PCAP_MAX_PINNED_SIZE_MB="${PCAP_MAX_PINNED_SIZE_MB:-$PCAP_MAX_TOTAL_SIZE_MB}"
CATEGORY_REFRESH_SECONDS="${CATEGORY_REFRESH_SECONDS:-5}"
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

# 1. No root needed: Docker does the privileged work. Running it as root still works.

# 2. Check Docker Installation
DOCKER_USER_UID="${SUDO_UID:-$(id -u)}"
ROOTLESS_DOCKER_SOCKET="/run/user/${DOCKER_USER_UID}/docker.sock"
if [ -S "$ROOTLESS_DOCKER_SOCKET" ]; then
  # Preserve the invoking user's rootless engine when this script was started with sudo.
  export DOCKER_HOST="unix://${ROOTLESS_DOCKER_SOCKET}"
fi

if ! command -v docker &> /dev/null; then
  echo -e "${RED}ERROR: Docker engine is not installed on this host.${NC}"
  echo -e "Please install Docker first: https://docs.docker.com/engine/install/"
  exit 1
fi
if [ "$DRY_RUN" != "1" ] && ! DOCKER_ERROR=$(docker info 2>&1 >/dev/null); then
  case "$DOCKER_ERROR" in
    *"ermission denied"*)
      echo -e "${RED}ERROR: your user is not allowed to use Docker yet.${NC}"
      echo -e "Add it to the docker group, then log out and in again (no need to run this script with sudo):"
      echo -e "  ${CYAN}sudo usermod -aG docker \$USER${NC}" ;;
    *)
      echo -e "${RED}ERROR: Docker is installed but not answering.${NC}"
      echo -e "Start it with ${CYAN}sudo systemctl start docker${NC} (or start your rootless Docker), then run this again."
      echo -e "Docker said: $(printf '%s' "$DOCKER_ERROR" | head -n1)" ;;
  esac
  exit 1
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
    if try_as_root sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1; then
      if [ -d /etc/sysctl.d ]; then
        echo "net.ipv4.ip_forward=1" | try_as_root tee /etc/sysctl.d/99-palantir-forward.conf >/dev/null 2>&1 || true
      fi
    else
      echo -e "${YELLOW}Note: IPv4 forwarding was left as it is (changing it needs root). Only hosts that route traffic for VMs need it.${NC}"
    fi
  fi

  # If this physical host runs KVM/libvirt VMs (virbr0), allow forwarded traffic to guest VMs
  if [ "$IS_VM" = "0" ] && ip link show virbr0 &>/dev/null; then
    try_as_root iptables -I FORWARD -o virbr0 -p tcp --dport "$PALANTIR_COLLECTOR_PORT" -j ACCEPT >/dev/null 2>&1 || true
    try_as_root iptables -I FORWARD -i virbr0 -j ACCEPT >/dev/null 2>&1 || true
  fi
fi

# 6. Check and Pull Latest Palantir Host Collector Image
# A locally built image is used only when asked for (COLLECTOR_IMAGE=palantir-host-collector:local),
# so a forgotten old build never replaces the published one.
COLLECTOR_IMAGE="${COLLECTOR_IMAGE:-abdullahahmadfarooqi/palantir-host-collector:latest}"
if [ "$DRY_RUN" != "1" ]; then
  if ! docker image inspect "${COLLECTOR_IMAGE}" &>/dev/null || [[ "${COLLECTOR_IMAGE}" == */* ]]; then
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
  else
    echo -e "${GREEN}✓ Using local collector image: ${COLLECTOR_IMAGE}${NC}"
  fi
fi

# 6b. Who is allowed to talk to / control this host's collector?
#     master  = only the PALANTIR master (it must present the shared AGENT_AUTH_TOKEN)
#     anyone  = no token: anybody who can reach port 20000 can read data AND kill processes
#     With no token and no terminal to ask on, setup stops.
ACCESS_MODE=""

valid_token() { [[ "$1" =~ ^[A-Za-z0-9._-]{32,}$ ]]; }

HOST_OWN_KEY=0
KEY_FILE=""

# Registering on a master: this host answers to a key of its own, so it never holds one that opens other hosts.
# Kept per master (named after its enroll token), so running setup again does not change it.
use_own_key() {
  local dir="${HOME:-/root}/.config/palantir" file
  file="${dir}/host-key-$(printf '%s' "$PALANTIR_ENROLL_TOKEN" | sha256sum | cut -c1-16)"
  KEY_FILE=$file
  AGENT_TOKEN=$(cat "$file" 2>/dev/null || true)
  if ! valid_token "$AGENT_TOKEN"; then
    # A reinstall: the collector that is running still holds this host's key, and the master knows that key.
    # Only a key of its own is taken; a shared key is never adopted.
    AGENT_TOKEN=$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' palantir-collector 2>/dev/null | sed -n 's/^PALANTIR_AGENT_TOKEN=//p')
    case "$AGENT_TOKEN" in palantir-host-*) valid_token "$AGENT_TOKEN" || AGENT_TOKEN="" ;; *) AGENT_TOKEN="" ;; esac
    [ -n "$AGENT_TOKEN" ] || AGENT_TOKEN="palantir-host-$(od -An -N24 -tx1 /dev/urandom | tr -d ' \n')"
    if [ "$DRY_RUN" != "1" ]; then
      # A key that is enrolled but not saved is lost: the next run makes another one and the master refuses it.
      (umask 077 && mkdir -p "$dir" && printf '%s\n' "$AGENT_TOKEN" > "$file") \
        || { echo -e "${RED}ERROR: cannot save this host's key to ${file}. Fix the folder's permissions, then run setup again.${NC}"; exit 1; }
    fi
  fi
  HOST_OWN_KEY=1
}

configure_access() {
  if [ -z "$AGENT_TOKEN" ] && [ -n "$PALANTIR_MASTER_URL" ] && [ -n "$PALANTIR_ENROLL_TOKEN" ]; then
    use_own_key
  fi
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

# 6c. Replace the previous collector and free its port. This comes after the image is downloaded and
#     the access choice is made, so a setup that stops earlier leaves the running collector alone.
prepare_collector_port() {
  local wanted=$PALANTIR_COLLECTOR_PORT moved
  echo -e "${CYAN}Removing any previous PALANTIR collector...${NC}"
  # The native service would take the port back at the next boot, so it is disabled too.
  if systemctl is-active --quiet palantir-collector.service 2>/dev/null; then
    echo "  Disabling the native palantir-collector service (replaced by the container)"
    try_as_root systemctl disable --now palantir-collector.service >/dev/null 2>&1 \
      || echo -e "${YELLOW}  Could not disable it without root. Run: sudo systemctl disable --now palantir-collector.service${NC}"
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
  echo -e "${YELLOW}Port ${wanted} could not be freed, so the collector uses ${moved}.${NC}"
}

PORT_MOVED_FROM=""
if [ "$DRY_RUN" != "1" ]; then
  prepare_collector_port
fi

# Handle Firewall (UFW / firewalld), for the port the collector will really use
FIREWALL_NOTES=()
if [ "$DRY_RUN" != "1" ]; then
  # "ufw status" needs root, so whether it is on is read from its config file.
  if command -v ufw &> /dev/null && grep -q '^ENABLED=yes' "${UFW_CONF:-/etc/ufw/ufw.conf}" 2>/dev/null; then
    if try_as_root ufw allow "${PALANTIR_COLLECTOR_PORT}/tcp" >/dev/null 2>&1; then
      echo -e "${GREEN}✓ Firewall port ${PALANTIR_COLLECTOR_PORT} opened.${NC}"
    else
      FIREWALL_NOTES+=("The UFW firewall is on and port ${PALANTIR_COLLECTOR_PORT} could not be opened without root. Run: sudo ufw allow ${PALANTIR_COLLECTOR_PORT}/tcp")
    fi
  fi
  # Left by an earlier VPN-based setup: it drops everything from the network, whatever UFW says.
  if systemctl is-active --quiet palantir-firewall.service 2>/dev/null; then
    FIREWALL_NOTES+=("An old PALANTIR firewall service blocks the collector port from the network. Remove it: sudo systemctl disable palantir-firewall.service && sudo nft delete table inet palantir")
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

# Passed by name: docker reads the value from this script's environment, so it is never on a command line (ps, dry run).
[ -z "$AGENT_TOKEN" ] || { export PALANTIR_AGENT_TOKEN="$AGENT_TOKEN"; EXTRA_ENV+=(-e PALANTIR_AGENT_TOKEN); }
[ "$ACCESS_MODE" != "anyone" ] || EXTRA_ENV+=(-e PALANTIR_ALLOW_ANON_KILL=1)
for var in PCAP_ENABLED PCAP_INTERFACE PCAP_SNAPLEN PCAP_ROTATION_SECONDS PCAP_HISTORY_SECONDS PCAP_FULL_SECONDS PCAP_TRIM_ENABLED PCAP_MAX_SIZE_MB PCAP_FILTER_EXCLUDE PCAP_STORAGE_DIR PCAP_COMPRESSION PCAP_SNAPSHOT_TTL_SECONDS PCAP_MAX_ACTIVE_SNAPSHOTS PCAP_ALERT_SNAPLEN PCAP_ALERT_WINDOW_SECONDS PCAP_MAX_TOTAL_SIZE_MB PCAP_MAX_PINNED_SIZE_MB CATEGORY_REFRESH_SECONDS CATEGORY_TIMEOUT_SECONDS PROCESS_LIMIT SOCKET_LIMIT ACTIONS_ENABLED UNREDACTED_LOGS PALANTIR_COLLECTOR_PORT PALANTIR_MASTER_URL PALANTIR_MASTER_CA PALANTIR_ADVERTISE_URL; do
  EXTRA_ENV+=(-e "$var=${!var}")
done
[ "${#CA_MOUNT[@]}" -eq 0 ] || EXTRA_ENV+=(-e PALANTIR_MASTER_CA=/etc/palantir/master-ca.crt)  # the path inside the container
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

# 7b. Started as root on a host with both engines: run the collector on the rootful one. Rootless Docker cannot
#     capture host traffic or read other processes' sockets; the rootless engine's containers are still read through
#     its socket (DOCKER_SOCKET above). Cleanup above already covered both engines.
ENGINE_ROOTLESS=0
[ -S "$ROOTLESS_DOCKER_SOCKET" ] && ENGINE_ROOTLESS=1
DOCKER_HINT=docker
ROOTFUL_ENGINE=unix:///var/run/docker.sock
if [ "$ENGINE_ROOTLESS" = 1 ] && [ "$(id -u)" = 0 ] && [ -S /var/run/docker.sock ]; then
  if [ "$DRY_RUN" = "1" ] || docker -H "$ROOTFUL_ENGINE" pull "${COLLECTOR_IMAGE}" &>/dev/null \
     || docker -H "$ROOTFUL_ENGINE" image inspect "${COLLECTOR_IMAGE}" &>/dev/null; then
    export DOCKER_HOST="$ROOTFUL_ENGINE"
    ENGINE_ROOTLESS=0
    DOCKER_HINT="docker -H ${ROOTFUL_ENGINE}"
    [ "$DRY_RUN" = "1" ] || echo -e "${GREEN}✓ Running the collector on the rootful Docker engine (packet capture and socket owners need it).${NC}"
  fi
fi

# 8. Deploy Palantir Host Hardware Collector
#    /:/host:ro,rslave  = the whole host tree read-only (disks, /proc, /sys, /run sockets, /etc, logs)
#    --net=host --pid=host = real host interfaces, sockets and per-process data
#    SYS_PTRACE = read every process' fds / mounts / network;  NET_ADMIN = read the firewall ruleset
#    Limits: the collector must never starve the host it watches, and its own log is rotated.
LIMIT_ARGS=(--cpus "${COLLECTOR_CPUS:-1}" --memory "${COLLECTOR_MEMORY:-512m}" --memory-swap "${COLLECTOR_MEMORY:-512m}")
build_run_args() {
  RUN_ARGS=(run -d
    --name palantir-collector
    --restart unless-stopped
    --net=host --pid=host
    ${LIMIT_ARGS[@]+"${LIMIT_ARGS[@]}"}
    --log-driver json-file --log-opt max-size=10m --log-opt max-file=3
    --cap-add SYS_PTRACE --cap-add NET_ADMIN --cap-add NET_RAW
    "${SECURITY_OPTS[@]}"
    -v "/:/host:ro${1}"
    -v palantir-collector-state:/var/lib/palantir-agent
    ${CA_MOUNT[@]+"${CA_MOUNT[@]}"}
    -e HOST_PROC=/host/proc -e HOST_SYS=/host/sys -e HOST_ROOT=/host -e HOST_LOG=/host/var/log
    -e HOME=/tmp
    "${EXTRA_ENV[@]}"
    "${COLLECTOR_IMAGE}"
    uvicorn collector:app --host 0.0.0.0 --port "${PALANTIR_COLLECTOR_PORT}")
}

if [ "$DRY_RUN" = "1" ]; then
  build_run_args ",rslave"
  printf 'docker'; printf ' %q' "${RUN_ARGS[@]}"; echo
  exit 0
fi

echo -e "${CYAN}Deploying Palantir Hardware Collector (Port ${PALANTIR_COLLECTOR_PORT})...${NC}"
MOUNT_OPTION=",rslave"
while build_run_args "$MOUNT_OPTION" && ! RUN_OUTPUT=$(docker "${RUN_ARGS[@]}" 2>&1); do
  docker rm -f palantir-collector &> /dev/null || true
  if [ -n "$MOUNT_OPTION" ] && echo "$RUN_OUTPUT" | grep -qi "shared or slave"; then
    echo -e "${YELLOW}Root mount is not shared on this host; using a plain read-only mount.${NC}"
    MOUNT_OPTION=""
  elif [ "${#LIMIT_ARGS[@]}" -gt 0 ] && echo "$RUN_OUTPUT" | grep -qiE "cgroup|NanoCPUs|CFS|memory limit"; then
    # Rootless Docker on cgroup v1 cannot limit a container.
    echo -e "${YELLOW}WARNING: this host's Docker cannot set limits; the collector runs without CPU and memory limits.${NC}"
    LIMIT_ARGS=()
  else
    echo -e "${RED}ERROR: could not start the collector:${NC}\n${RUN_OUTPUT}"
    exit 1
  fi
done

# 9. Wait until the collector answers
HEALTHY=0
for _ in $(seq 1 25); do
  if curl -fsS --max-time 2 http://127.0.0.1:${PALANTIR_COLLECTOR_PORT}/healthz &> /dev/null; then HEALTHY=1; break; fi
  sleep 1
done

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

# 11. The address the master should use: the one this host uses to reach the master, if it is known.
COLLECTOR_URL="http://${HOST_IP}:${PALANTIR_COLLECTOR_PORT}"
if [ -n "$PALANTIR_ADVERTISE_URL" ]; then
  COLLECTOR_URL="${PALANTIR_ADVERTISE_URL%/}"
elif [ -n "$PALANTIR_MASTER_URL" ]; then
  MASTER_HOST=$(printf '%s' "$PALANTIR_MASTER_URL" | sed -E 's#^[a-zA-Z]+://([^/:]+).*#\1#')
  MASTER_IP=$(getent ahostsv4 "$MASTER_HOST" 2>/dev/null | awk 'NR == 1 { print $1 }')
  SRC_IP=$([ -z "$MASTER_IP" ] || ip route get "$MASTER_IP" 2>/dev/null | awk '{for (i = 1; i <= NF; i++) if ($i == "src") { print $(i + 1); exit }}')
  [ -z "$SRC_IP" ] || COLLECTOR_URL="http://${SRC_IP}:${PALANTIR_COLLECTOR_PORT}"
fi

# 12. Register on the master, so nobody has to type this host's address into the UI.
#     201/200 = registered, 409 = the master knows this machine as removed, or with another address or key.
NODE_NAME=$(hostname | tr -c 'A-Za-z0-9_.\n-' '-' | cut -c1-253)
ENROLL_RESULT=""
if [ "$HEALTHY" = "1" ] && [ -n "$PALANTIR_MASTER_URL" ] && [ -n "$PALANTIR_ENROLL_TOKEN" ]; then
  if [ "$IS_VM" = "1" ] && [ -z "$PALANTIR_ADVERTISE_URL" ] && [[ "$COLLECTOR_URL" =~ //10\.0\.2\. ]]; then
    # A second adapter (host-only or bridged) is usually how the master reaches a VM; name it rather than say "forward a port".
    OTHER_IP=$(ip -4 -o addr show scope global 2>/dev/null | awk '$2 !~ /^(docker|br-|veth|virbr|cni|flannel)/ { sub(/\/.*/, "", $4); print $4 }' | grep -v '^10\.0\.2\.' | head -n1)
    if [ -n "$OTHER_IP" ]; then
      ENROLL_RESULT="nat: the route to the master leaves through VirtualBox NAT (${COLLECTOR_URL}), which the master cannot reach. This VM also has ${OTHER_IP}: if the master can reach it, rerun with PALANTIR_ADVERTISE_URL=http://${OTHER_IP}:${PALANTIR_COLLECTOR_PORT}"
    else
      ENROLL_RESULT="nat: this VM sits behind VirtualBox NAT (${COLLECTOR_URL} is not reachable from outside). Forward a port with Automatic-VM-Setup-For-NAT.sh and rerun with PALANTIR_ADVERTISE_URL=http://<host-ip>:<port>"
    fi
  else
    ENROLL_BODY=$(mktemp)
    KEY_FIELD=""
    [ "$HOST_OWN_KEY" = "0" ] || KEY_FIELD=",\"agent_token\":\"${AGENT_TOKEN}\""
    # The body goes in on stdin, so the key does not show up in the process list.
    ENROLL_CODE=$(printf '{"hostname":"%s","collector_url":"%s","os_type":"linux"%s}' "$NODE_NAME" "$COLLECTOR_URL" "$KEY_FIELD" | curl -sS --max-time 30 -o "$ENROLL_BODY" -w '%{http_code}' -X POST \
      ${CURL_CA[@]+"${CURL_CA[@]}"} -H "Authorization: Bearer ${PALANTIR_ENROLL_TOKEN}" -H 'Content-Type: application/json' \
      --data-binary @- \
      "${PALANTIR_MASTER_URL%/}/api/v1/nodes" 2>/dev/null) || ENROLL_CODE="000"
    case "$ENROLL_CODE" in
      200|201) ENROLL_RESULT="registered"
        ! grep -q '"pending_approval":true' "$ENROLL_BODY" || ENROLL_RESULT="pending" ;;
      409) ENROLL_RESULT="exists: $(grep -o '"detail":"[^"]*"' "$ENROLL_BODY" | cut -d'"' -f4)" ;;
      000) ENROLL_RESULT="failed: the master at ${PALANTIR_MASTER_URL} did not answer. 127.0.0.1 means this machine only. For another master: check this computer can reach it, and that its setup was told other machines will connect" ;;
      *) ENROLL_RESULT="failed (HTTP ${ENROLL_CODE}): $(grep -o '"detail":"[^"]*"' "$ENROLL_BODY" | cut -d'"' -f4)" ;;
    esac
    rm -f "$ENROLL_BODY"
  fi
fi

# 13. Packet capture can fail after a "successful" start (e.g. rootless Docker cannot open host interfaces).
CAPTURE_PROBLEM=""
if [ "$HEALTHY" = "1" ] && [ "$PCAP_ENABLED" = "1" ]; then
  TOKEN_HEADER=()
  [ -z "$AGENT_TOKEN" ] || TOKEN_HEADER=(-H "X-Palantir-Agent-Token: ${AGENT_TOKEN}")
  for _ in $(seq 1 10); do
    CAPTURE=$(curl -fsS --max-time 5 "${TOKEN_HEADER[@]}" "http://127.0.0.1:${PALANTIR_COLLECTOR_PORT}/v1/capabilities" 2>/dev/null \
      | grep -o '"name": *"packet_capture"[^}]*}' | head -n1)
    CAPTURE_STATE=$(printf '%s' "$CAPTURE" | grep -o '"status": *"[a-z_]*"' | head -n1 | sed -E 's/.*"([a-z_]+)"$/\1/')
    if [ "$CAPTURE_STATE" = "available" ]; then break; fi
    if [ "$CAPTURE_STATE" = "unavailable" ]; then
      CAPTURE_PROBLEM=$(printf '%s' "$CAPTURE" | grep -o '"last_error": *"[^"]*"' | sed -E 's/^"last_error": *"//; s/"$//')
      CAPTURE_PROBLEM="${CAPTURE_PROBLEM:-unknown error}"
      break
    fi
    sleep 1
  done
fi

echo -e "\n${GREEN}=====================================================${NC}"
if [ "$HEALTHY" = "1" ]; then
  echo -e "${GREEN}      ✓ PALANTIR HOST SETUP COMPLETED SUCCESSFULLY   ${NC}"
else
  echo -e "${YELLOW}      ! Collector started but is not answering yet    ${NC}"
  echo -e "${YELLOW}        Check: ${DOCKER_HINT} logs palantir-collector${NC}"
fi
echo -e "${GREEN}=====================================================${NC}"

echo -e "System Environment        : ${CYAN}${SYS_TYPE}${NC}"
if [ "$IS_VM" = "0" ] && ip link show virbr0 &>/dev/null; then
  echo -e "KVM Bridge Detected       : ${YELLOW}virbr0 (Subnet 192.168.122.0/24 forwarding active)${NC}"
fi
if [ -n "$IFACE" ]; then
  echo -e "Network Interface Detected: ${YELLOW}${IFACE}${NC}"
fi
# The address the master uses: the default route may leave through NAT while the master is on another adapter.
echo -e "Collector address         : ${CYAN}${COLLECTOR_URL}${NC}"
if [ "$IS_VM" = "1" ] && [[ "$COLLECTOR_URL" =~ //(192\.168\.122\.|10\.0\.2\.) ]] && [[ "$ENROLL_RESULT" != nat:* ]]; then
  echo -e "${YELLOW}Note: this VM is reachable only through its internal NAT address (${COLLECTOR_URL}).${NC}"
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

# The native installer must get this host's own key: from its key file when it has one, so the key is not typed on a sudo line.
NATIVE_INSTALL_ENV="PALANTIR_AGENT_TOKEN=<token>"
[ "$HOST_OWN_KEY" != "1" ] || NATIVE_INSTALL_ENV="PALANTIR_AGENT_TOKEN_FILE=${KEY_FILE}"
[ -z "$PALANTIR_MASTER_URL" ] || NATIVE_INSTALL_ENV="${NATIVE_INSTALL_ENV} PALANTIR_MASTER_URL=${PALANTIR_MASTER_URL}"
[ -z "$PALANTIR_ADVERTISE_URL" ] || NATIVE_INSTALL_ENV="${NATIVE_INSTALL_ENV} PALANTIR_ADVERTISE_URL=${PALANTIR_ADVERTISE_URL}"

if [ -n "$CAPTURE_PROBLEM" ]; then
  echo -e "${YELLOW}Packet capture is NOT working: ${CAPTURE_PROBLEM}${NC}"
  if [ "$ENGINE_ROOTLESS" = 1 ]; then
    echo -e "${YELLOW}  Rootless Docker cannot capture host traffic. Use rootful Docker, or the native service:${NC}"
    echo -e "  ${CYAN}sudo ${NATIVE_INSTALL_ENV} bash scripts/Install-Collector-Service.sh${NC}"
  fi
  echo -e "  Metrics, logs and controls still work."
fi
if [ "$ENGINE_ROOTLESS" = 1 ]; then
  echo -e "${YELLOW}Rootless Docker: the Network sockets view cannot show which process owns a socket (PID / Process).${NC}"
  echo -e "  The kernel only lets real root read other processes' open files. For full detail use rootful Docker or:"
  echo -e "  ${CYAN}sudo ${NATIVE_INSTALL_ENV} bash scripts/Install-Collector-Service.sh${NC}"
fi
[ -z "$PORT_MOVED_FROM" ] || echo -e "${YELLOW}Port ${PORT_MOVED_FROM} was busy, so the collector listens on ${PALANTIR_COLLECTOR_PORT}.${NC}"
case "$ENROLL_RESULT" in
  registered) echo -e "${GREEN}✓ Registered on the master as '${NODE_NAME}' (${COLLECTOR_URL}). It appears in the UI within a minute.${NC}" ;;
  pending) echo -e "${YELLOW}✓ Sent to the master as '${NODE_NAME}' (${COLLECTOR_URL}). An admin must approve it under Hosts before it is monitored.${NC}" ;;
  exists*) echo -e "${YELLOW}The master already knows this machine (removed there, or with another address or key), so '${NODE_NAME}' was NOT updated.${NC}"
      [ "$ENROLL_RESULT" = "exists: " ] || [ "$ENROLL_RESULT" = exists ] || echo -e "  The master said: ${ENROLL_RESULT#exists: }"
      echo -e "  Fix it once as admin: Hosts → Register host, address ${CYAN}${COLLECTOR_URL}${NC}. After that the heartbeat keeps the address current." ;;
  "") echo -e "Register this host on the master (Hosts → Register host) with the address: ${CYAN}${COLLECTOR_URL}${NC}"
      echo -e "  To skip this step next time, run with PALANTIR_MASTER_URL and PALANTIR_ENROLL_TOKEN (the master setup prints the full line)." ;;
  nat:*) echo -e "${YELLOW}Not registered on the master: ${ENROLL_RESULT#nat: }${NC}" ;;
  *)  echo -e "${YELLOW}Could not register on the master automatically: ${ENROLL_RESULT}${NC}"
      echo -e "  Register it by hand (Hosts → Register host) with the address: ${CYAN}${COLLECTOR_URL}${NC}" ;;
esac
if [ "$HOST_OWN_KEY" = "1" ] && [ "$ENROLL_RESULT" != "registered" ]; then
  echo -e "To register by hand, the form also needs this host's key: ${CYAN}cat ~/.config/palantir/host-key-$(printf '%s' "$PALANTIR_ENROLL_TOKEN" | sha256sum | cut -c1-16)${NC}"
fi
for note in "${FIREWALL_NOTES[@]}"; do
  echo -e "${YELLOW}${note}${NC}"
done
if [ -n "$AGENT_TOKEN" ]; then  # reads the token from the container, so it never lands in the terminal history
  echo -e "Troubleshooting: curl -s -H \"X-Palantir-Agent-Token: \$(${DOCKER_HINT} inspect -f '{{range .Config.Env}}{{println .}}{{end}}' palantir-collector | sed -n 's/^PALANTIR_AGENT_TOKEN=//p')\" http://127.0.0.1:${PALANTIR_COLLECTOR_PORT}/api/v1/diagnostics"
else
  echo -e "Troubleshooting: curl -s http://127.0.0.1:${PALANTIR_COLLECTOR_PORT}/api/v1/diagnostics"
fi
echo -e "=====================================================\n"
