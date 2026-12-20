#!/usr/bin/env bash
# Rotate one API token without a moment where callers are refused.
#   scripts/Rotate-Secrets.sh read|analyst|operator|admin|enroll   make a new token; the old one keeps working
#   scripts/Rotate-Secrets.sh --finish                             drop the old tokens once everything uses the new ones
# It edits .env, then recreates the running containers that carry a token (backend, ui, edge, caddy) so they use it.
set -euo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
ENV_FILE="${PALANTIR_ENV_FILE:-$ROOT/.env}"
[ -f "$ENV_FILE" ] || { echo "No $ENV_FILE to rotate." >&2; exit 1; }

get() { sed -n "s/^$1=//p" "$ENV_FILE" | tail -n1; }
put() {  # replaces the line or adds it; the value never appears on a command line
  local tmp; tmp="$(umask 077 && mktemp "$ENV_FILE.XXXXXX")"
  { grep -v "^$1=" "$ENV_FILE" || true; printf '%s=%s\n' "$1" "$2"; } > "$tmp"
  chmod --reference="$ENV_FILE" "$tmp" 2>/dev/null || chmod 600 "$tmp"
  mv "$tmp" "$ENV_FILE"
}

# The ui and edge proxies are in compose profiles, so a plain "docker compose up -d" would leave them on the old token.
apply() {
  local services="" name running
  if [ "$ENV_FILE" != "$ROOT/.env" ] || ! command -v docker >/dev/null 2>&1; then
    echo "Recreate the containers that use the tokens: docker compose --profile ui --profile edge up -d --no-deps backend ui edge caddy (only those you run)"
    return 0
  fi
  running="$(docker ps --format '{{.Names}}' 2>/dev/null || true)"
  for name in backend ui edge caddy; do
    grep -qx "palantir-$name" <<< "$running" && services="$services $name"
  done
  [ -n "$services" ] || { echo "No PALANTIR container is running; the new tokens apply when the stack starts."; return 0; }
  echo "Recreating${services} with the new tokens..."
  # shellcheck disable=SC2086  # one service per word
  (cd "$ROOT" && docker compose --profile ui --profile edge up -d --no-deps $services)
}

case "${1:-}" in
  --finish)
    put PALANTIR_API_PREVIOUS_TOKENS ""
    apply
    echo "Old tokens removed." ;;
  read | analyst | operator | admin | enroll)
    name="PALANTIR_API_$(printf '%s' "$1" | tr 'a-z' 'A-Z')_TOKEN"
    old="$(get "$name")"
    [ -n "$old" ] || { echo "$name is not set, so there is nothing to rotate. Set it to a new token instead." >&2; exit 1; }
    new="$(head -c 48 /dev/urandom | base64 | tr -d '/+=\n' | head -c 48)"
    previous="$(get PALANTIR_API_PREVIOUS_TOKENS)"
    put PALANTIR_API_PREVIOUS_TOKENS "${previous:+$previous,}$1:$old"
    put "$name" "$new"
    echo "New $1 token saved in $ENV_FILE (the old one still works)."
    apply
    echo "Move every other caller to the new token, then run: scripts/Rotate-Secrets.sh --finish" ;;
  *)
    echo "Usage: $0 read|analyst|operator|admin|enroll | --finish" >&2; exit 2 ;;
esac
