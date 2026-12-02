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

fail() { echo "ERROR: $*" >&2; exit 1; }
run() { if [ "$DRY_RUN" = 1 ]; then printf '+ %s\n' "$*"; else "$@"; fi; }

[[ "$PORT" =~ ^[0-9]+$ ]] && [ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] || fail "PALANTIR_COLLECTOR_PORT must be 1-65535"
command -v python3 >/dev/null || fail "python3 is required"
command -v systemctl >/dev/null || fail "systemd is required"
command -v tcpdump >/dev/null || echo "WARNING: tcpdump is not installed; packet capture will be unavailable."

if [ "$DRY_RUN" = 0 ]; then
  [ "$(id -u)" = 0 ] || fail "run with sudo (or use --dry-run to preview)"
  if command -v docker >/dev/null && [ -n "$(docker ps -q --filter 'name=^palantir-collector$' 2>/dev/null)" ]; then
    fail "the Docker collector 'palantir-collector' is running. Stop it yourself first: docker stop palantir-collector && docker update --restart=no palantir-collector"
  fi
  if ! systemctl is-active --quiet palantir-collector && command -v ss >/dev/null && ss -H -ltn "sport = :$PORT" | grep -q .; then
    fail "port $PORT is in use (see: ss -ltnp 'sport = :$PORT'). Choose another with PALANTIR_COLLECTOR_PORT."
  fi
  [ -f "$ENV_FILE" ] || [ -n "$TOKEN" ] || fail "set PALANTIR_AGENT_TOKEN (it must match AGENT_AUTH_TOKEN on the master)"
fi

run install -d -m 0755 "$PREFIX"
run install -m 0644 "$REPO_ROOT"/agent/*.py "$REPO_ROOT/agent/requirements.txt" "$PREFIX/"
run install -d -m 0755 "$PREFIX/collectors" "$PREFIX/routes"
run install -m 0644 "$REPO_ROOT"/agent/collectors/*.py "$PREFIX/collectors/"
run install -m 0644 "$REPO_ROOT"/agent/routes/*.py "$PREFIX/routes/"
run python3 -m venv "$PREFIX/venv"
run "$PREFIX/venv/bin/pip" install --quiet -r "$PREFIX/requirements.txt"
run install -d -m 0700 /etc/palantir

if [ "$DRY_RUN" = 1 ]; then
  echo "+ write $ENV_FILE (mode 0600) unless it already exists"
elif [ ! -f "$ENV_FILE" ]; then
  ( umask 077
    {
      echo "PALANTIR_AGENT_TOKEN=$TOKEN"
      echo "PALANTIR_COLLECTOR_PORT=$PORT"
      echo "PCAP_ENABLED=${PCAP_ENABLED:-1}"
      echo "PCAP_SNAPLEN=${PCAP_SNAPLEN:-262144}"
      echo "PCAP_FILTER_EXCLUDE=\"${PCAP_FILTER_EXCLUDE:-port $PORT or port 8000}\""
      # Optional: report address changes to the master (see docs/resilience.md).
      echo "PALANTIR_MASTER_URL=${PALANTIR_MASTER_URL:-}"
      echo "PALANTIR_MASTER_CA=${PALANTIR_MASTER_CA:-}"
    } > "$ENV_FILE" )
else
  echo "Keeping existing $ENV_FILE"
fi

run install -m 0644 "$REPO_ROOT/deploy/systemd/palantir-collector.service" "$UNIT"
run systemctl daemon-reload
run systemctl enable --now palantir-collector
echo "Done. Check with: systemctl status palantir-collector"
