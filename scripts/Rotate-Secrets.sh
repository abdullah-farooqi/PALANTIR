#!/usr/bin/env bash
# Rotate one API token without a moment where callers are refused.
#   scripts/Rotate-Secrets.sh read|analyst|operator|admin|enroll   make a new token; the old one keeps working
#   scripts/Rotate-Secrets.sh --finish                             drop the old tokens once everything uses the new ones
# It edits .env only. Restart the stack afterwards (docker compose up -d) for the change to take effect.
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

case "${1:-}" in
  --finish)
    put PALANTIR_API_PREVIOUS_TOKENS ""
    echo "Old tokens removed. Restart the stack: docker compose up -d" ;;
  read | analyst | operator | admin | enroll)
    name="PALANTIR_API_$(printf '%s' "$1" | tr 'a-z' 'A-Z')_TOKEN"
    old="$(get "$name")"
    [ -n "$old" ] || { echo "$name is not set, so there is nothing to rotate. Set it to a new token instead." >&2; exit 1; }
    new="$(head -c 48 /dev/urandom | base64 | tr -d '/+=\n' | head -c 48)"
    previous="$(get PALANTIR_API_PREVIOUS_TOKENS)"
    put PALANTIR_API_PREVIOUS_TOKENS "${previous:+$previous,}$1:$old"
    put "$name" "$new"
    echo "New $1 token saved in $ENV_FILE (the old one still works)."
    echo "Restart the stack, move every caller to the new token, then run: scripts/Rotate-Secrets.sh --finish" ;;
  *)
    echo "Usage: $0 read|analyst|operator|admin|enroll | --finish" >&2; exit 2 ;;
esac
