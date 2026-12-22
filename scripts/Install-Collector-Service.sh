#!/usr/bin/env bash
# Install the PALANTIR host collector as a native systemd service (no Docker needed).
#   sudo PALANTIR_AGENT_TOKEN=... bash scripts/Install-Collector-Service.sh
#   bash scripts/Install-Collector-Service.sh --dry-run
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
for url in "$MASTER_URL" "$ADVERTISE_URL"; do
  [ -z "$url" ] || [[ "$url" =~ ^https?://[^[:space:]]+$ ]] || fail "a master or advertise address must be one line starting with http:// or https://"
done
[[ "$MASTER_CA" =~ ^[^[:space:]]*$ ]] || fail "PALANTIR_MASTER_CA must be one path without spaces"
# The newest suitable Python wins: Rocky 9 and Amazon Linux 2023 ship python3 as 3.9 and offer python3.12 beside it.
PYTHON=""
for candidate in python3.13 python3.12 python3.11 python3.10 python3; do
  if command -v "$candidate" >/dev/null && "$candidate" -c 'import sys; sys.exit(sys.version_info < (3, 10))' 2>/dev/null; then
    PYTHON="$candidate"; break
  fi
done
[ -n "$PYTHON" ] || fail "Python 3.10 or newer is required (python3 here is: $(python3 -V 2>&1 || echo missing)). Install python3.12 (dnf install python3.12 / apt install python3.12) or use the Docker collector (scripts/Automatic-Host-Setup.sh) instead."
"$PYTHON" -c 'import ensurepip, venv' 2>/dev/null || fail "$PYTHON cannot make a venv: install python3-venv (apt) or python3-virtualenv first"
command -v systemctl >/dev/null || fail "systemd is required"
command -v tcpdump >/dev/null || echo "WARNING: tcpdump is not installed; packet capture will be unavailable."

if [ "$DRY_RUN" = 0 ]; then
  [ "$(id -u)" = 0 ] || fail "run with sudo (or use --dry-run to preview)"
  if command -v docker >/dev/null && [ -n "$(docker ps -q --filter 'name=^palantir-collector$' 2>/dev/null)" ]; then
    fail "the Docker collector 'palantir-collector' is running. Stop it yourself first: docker stop palantir-collector && docker update --restart=no palantir-collector"
  fi
  if ! systemctl is-active --quiet palantir-collector && command -v ss >/dev/null && [ -n "$(ss -H -ltn "sport = :$PORT")" ]; then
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
  echo "Keeping existing $ENV_FILE: the token and addresses above were NOT applied. Edit it, then: systemctl restart palantir-collector"
fi

run install -m 0644 "$REPO_ROOT/deploy/systemd/palantir-collector.service" "$UNIT"
run systemctl daemon-reload
run systemctl enable palantir-collector
# "enable --now" leaves a running service alone, so an upgrade would keep running the old code.
run systemctl restart palantir-collector
echo "Done. Check with: systemctl status palantir-collector"
