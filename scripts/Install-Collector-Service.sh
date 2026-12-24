#!/usr/bin/env bash
# Install the PALANTIR host collector as a native service (no Docker needed): systemd, OpenRC (Alpine) or runit (Void).
#   sudo PALANTIR_AGENT_TOKEN=... bash scripts/Install-Collector-Service.sh
#   bash scripts/Install-Collector-Service.sh --dry-run
# PALANTIR_INIT=systemd|openrc|runit overrides the detected service manager. Alpine needs bash first: apk add bash
# It never stops or kills anything: if the port or a collector is in use it says so and exits.
set -euo pipefail

DRY_RUN=0
[ "${1:-}" = "--dry-run" ] && DRY_RUN=1
REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
PREFIX=/opt/palantir-collector
ENV_FILE=/etc/palantir/collector.env
UNIT=/etc/systemd/system/palantir-collector.service
PORT="${PALANTIR_COLLECTOR_PORT:-20000}"
TOKEN="${PALANTIR_AGENT_TOKEN:-}"
MASTER_URL="${PALANTIR_MASTER_URL:-}"
ADVERTISE_URL="${PALANTIR_ADVERTISE_URL:-}"
MASTER_CA="${PALANTIR_MASTER_CA:-}"

fail() { echo "ERROR: $*" >&2; exit 1; }
run() { if [ "$DRY_RUN" = 1 ]; then printf '+ %s\n' "$*"; else "$@"; fi; }

[[ "$PORT" =~ ^[0-9]+$ ]] && [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] || fail "PALANTIR_COLLECTOR_PORT must be 1-65535"
# The host's own key can be given as a file (setup keeps it in ~/.config/palantir), so it is not typed on a sudo command line.
if [ -z "$TOKEN" ] && [ -n "${PALANTIR_AGENT_TOKEN_FILE:-}" ]; then
  TOKEN=$(head -n1 "$PALANTIR_AGENT_TOKEN_FILE" 2>/dev/null) || true
  [ -n "$TOKEN" ] || fail "cannot read a key from PALANTIR_AGENT_TOKEN_FILE"
fi
# These go into a file that systemd reads as root: one line each, and the token in the form the master accepts.
[ -z "$TOKEN" ] || [[ "$TOKEN" =~ ^[A-Za-z0-9._-]{32,}$ ]] || fail "PALANTIR_AGENT_TOKEN must be at least 32 characters (letters, digits, . _ -)"
# OpenRC and runit run that file as shell on every start, so a value may not hold a character the shell acts on.
for url in "$MASTER_URL" "$ADVERTISE_URL"; do
  [ -z "$url" ] || [[ "$url" =~ ^https?://[A-Za-z0-9._~:/@%+=,-]+$ ]] || fail "a master or advertise address must start with http:// or https:// and use only letters, digits and . _ ~ : / @ % + = , -"
done
[[ "$MASTER_CA" =~ ^[A-Za-z0-9._/-]*$ ]] || fail "PALANTIR_MASTER_CA must be a path of letters, digits and . _ / -"
[[ "${PCAP_ENABLED:-1}" =~ ^[01]$ ]] || fail "PCAP_ENABLED must be 0 or 1"
[[ "${PCAP_SNAPLEN:-262144}" =~ ^[0-9]{1,7}$ ]] || fail "PCAP_SNAPLEN must be a number"
case "${PCAP_FILTER_EXCLUDE:-}" in  # it is written inside double quotes, where these four would still act
  *[\$\`\"\\]* | *$'\n'*) fail 'PCAP_FILTER_EXCLUDE may not contain $ ` " \ or a line break' ;;
esac
# What to type to install Python, venv and tcpdump here, read from os-release; nothing when the distro is not one we know.
OS_RELEASE_FILE="${PALANTIR_OS_RELEASE:-/etc/os-release}"
os_release_value() {  # ID, ID_LIKE or VERSION_ID, read as text: this script runs as root and never runs the file
  [ -r "$OS_RELEASE_FILE" ] || return 0
  sed -n "s/^$1=//p" "$OS_RELEASE_FILE" | head -n 1 | tr -d "\"'"
}
install_hint() {
  case " $(os_release_value ID) $(os_release_value ID_LIKE) " in
    *" debian "* | *" ubuntu "*) echo "apt install python3 python3-venv tcpdump" ;;
    *" alpine "*) echo "apk add python3 py3-pip tcpdump" ;;
    *" suse "* | *" opensuse "* | *" sles "*) echo "zypper install python311 tcpdump" ;;
    *" rhel "* | *" fedora "* | *" centos "*)
      case "$(os_release_value VERSION_ID)" in
        2 | 6* | 7*) ;;  # too old for any packaged Python 3.10 (Amazon Linux 2, RHEL 7): the Docker collector is the way
        8*) echo "dnf install python3.11 tcpdump" ;;
        *) echo "dnf install python3.12 tcpdump" ;;
      esac ;;
  esac
}
HINT="$(install_hint)"
# The newest suitable Python wins: Rocky 9 and Amazon Linux 2023 ship python3 as 3.9 and offer python3.12 beside it.
PYTHON=""
NO_VENV=""  # the newest suitable Python that cannot make a venv, named in the refusal if none can
for candidate in python3.13 python3.12 python3.11 python3.10 python3; do
  if command -v "$candidate" >/dev/null && "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null; then
    if "$candidate" -c 'import ensurepip, venv' 2>/dev/null; then PYTHON="$candidate"; break; fi
    NO_VENV="${NO_VENV:-$candidate}"
  fi
done
[ -n "$PYTHON" ] || [ -z "$NO_VENV" ] || fail "$NO_VENV cannot make a venv: install python3-venv (apt) or python3-virtualenv first.${HINT:+ On this system: $HINT.}"
[ -n "$PYTHON" ] || fail "Python 3.10 or newer is required (python3 here is: $(python3 -V 2>&1 || echo missing)).${HINT:+ On this system: $HINT.} Or use the Docker collector (scripts/Automatic-Host-Setup.sh) instead."
if ! command -v tcpdump >/dev/null; then
  TCPDUMP_WARNING="WARNING: tcpdump is not installed; packet capture will be unavailable."
  if [ -n "$HINT" ]; then read -r PKG_TOOL PKG_VERB _ <<< "$HINT"; TCPDUMP_WARNING="$TCPDUMP_WARNING Install it with: $PKG_TOOL $PKG_VERB tcpdump"; fi
  echo "$TCPDUMP_WARNING"
fi

# The service manager: PALANTIR_INIT chooses; otherwise the first one the host runs.
INIT="${PALANTIR_INIT:-}"
if [ -z "$INIT" ]; then
  if [ -d /run/systemd/system ] && command -v systemctl >/dev/null; then INIT=systemd
  elif [ -d /run/openrc ] && command -v rc-service >/dev/null; then INIT=openrc
  elif command -v sv >/dev/null && { [ -d /etc/service ] || [ -d /var/service ]; }; then INIT=runit
  elif command -v systemctl >/dev/null; then INIT=systemd  # systemd tools without a running systemd: a chroot, as before
  fi
fi
case "$INIT" in
  systemd | openrc | runit) ;;
  "") fail "no supported service manager found (systemd, OpenRC or runit). Set PALANTIR_INIT=systemd|openrc|runit to choose, or use the Docker collector (scripts/Automatic-Host-Setup.sh)." ;;
  *) fail "PALANTIR_INIT must be systemd, openrc or runit" ;;
esac
already_running() {
  case "$INIT" in
    systemd) systemctl is-active --quiet palantir-collector ;;
    openrc) rc-service palantir-collector status >/dev/null 2>&1 ;;
    runit) sv status palantir-collector 2>/dev/null | grep -q '^run:' ;;
  esac
}

if [ "$DRY_RUN" = 0 ]; then
  [ "$(id -u)" = 0 ] || fail "run with sudo (or use --dry-run to preview)"
  if command -v docker >/dev/null && [ -n "$(docker ps -q --filter 'name=^palantir-collector$' 2>/dev/null)" ]; then
    fail "the Docker collector 'palantir-collector' is running. Stop it yourself first: docker stop palantir-collector && docker update --restart=no palantir-collector"
  fi
  if ! already_running && command -v ss >/dev/null && [ -n "$(ss -H -ltn "sport = :$PORT")" ]; then
    fail "port $PORT is in use (see: ss -ltnp 'sport = :$PORT'). Choose another with PALANTIR_COLLECTOR_PORT."
  fi
  [ -f "$ENV_FILE" ] || [ -n "$TOKEN" ] || fail "set PALANTIR_AGENT_TOKEN (it must match AGENT_AUTH_TOKEN on the master)"
fi

run install -d -m 0755 "$PREFIX"
run install -m 0644 "$REPO_ROOT"/agent/*.py "$REPO_ROOT/agent/requirements.txt" "$PREFIX/"
run install -d -m 0755 "$PREFIX/collectors" "$PREFIX/platforms" "$PREFIX/routes"
run install -m 0644 "$REPO_ROOT"/agent/collectors/*.py "$PREFIX/collectors/"
run install -m 0644 "$REPO_ROOT"/agent/platforms/*.py "$PREFIX/platforms/"
run install -m 0644 "$REPO_ROOT"/agent/routes/*.py "$PREFIX/routes/"
run "$PYTHON" -m venv "$PREFIX/venv"
run "$PREFIX/venv/bin/pip" install --quiet -r "$PREFIX/requirements.txt"
run install -d -m 0700 /etc/palantir

env_lines() {
  echo "PALANTIR_AGENT_TOKEN=$TOKEN"
  echo "PALANTIR_COLLECTOR_PORT=$PORT"
  echo "PCAP_ENABLED=${PCAP_ENABLED:-1}"
  echo "PCAP_SNAPLEN=${PCAP_SNAPLEN:-262144}"
  echo "PCAP_FILTER_EXCLUDE=\"${PCAP_FILTER_EXCLUDE:-port $PORT or port 8000}\""
  # Optional: report address changes to the master (see docs/resilience.md).
  echo "PALANTIR_MASTER_URL=$MASTER_URL"
  echo "PALANTIR_MASTER_CA=$MASTER_CA"
  # The address the master should use, when it is not the one this host's route to the master shows (NAT, VPN).
  echo "PALANTIR_ADVERTISE_URL=$ADVERTISE_URL"
}

if [ "$DRY_RUN" = 1 ]; then
  echo "+ write $ENV_FILE (mode 0600) unless it already exists:"
  env_lines | sed -e 's/^PALANTIR_AGENT_TOKEN=..*/PALANTIR_AGENT_TOKEN=<hidden>/' -e 's/^/+ /'
elif [ ! -f "$ENV_FILE" ]; then
  ( umask 077; env_lines > "$ENV_FILE" )
else
  case "$INIT" in systemd) RESTART="systemctl restart palantir-collector" ;; openrc) RESTART="rc-service palantir-collector restart" ;; *) RESTART="sv restart palantir-collector" ;; esac
  echo "Keeping existing $ENV_FILE: the token and addresses above were NOT applied. Edit it, then: $RESTART"
fi

case "$INIT" in
  systemd)
    run install -m 0644 "$REPO_ROOT/deploy/systemd/palantir-collector.service" "$UNIT"
    run systemctl daemon-reload
    run systemctl enable palantir-collector
    # "enable --now" leaves a running service alone, so an upgrade would keep running the old code.
    run systemctl restart palantir-collector
    echo "Done. Check with: systemctl status palantir-collector" ;;
  openrc)
    run install -m 0755 "$REPO_ROOT/deploy/openrc/palantir-collector" /etc/init.d/palantir-collector
    run rc-update add palantir-collector default
    run rc-service palantir-collector restart
    echo "Done. Check with: rc-service palantir-collector status" ;;
  runit)
    SV_DIR=/etc/sv/palantir-collector
    LINK_DIR=/etc/service; [ -d /var/service ] && LINK_DIR=/var/service  # Void links services in /var/service
    LINKED=0; [ -e "$LINK_DIR/palantir-collector" ] && LINKED=1
    run install -d -m 0755 "$SV_DIR"
    run install -m 0755 "$REPO_ROOT/deploy/runit/run" "$SV_DIR/run"
    run ln -sfn "$SV_DIR" "$LINK_DIR/palantir-collector"
    # A new link is picked up by runsvdir within seconds; an upgrade needs the running collector restarted.
    [ "$LINKED" = 0 ] || run sv restart palantir-collector
    echo "Done. Check with: sv status palantir-collector (a first start can take up to 5 seconds)" ;;
esac
