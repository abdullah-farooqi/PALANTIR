#!/usr/bin/env bash
# Every service that drops all Linux capabilities and runs tshark must keep SETUID and SETGID: run_tshark starts
# tshark as "nobody". Without them analysis still finishes, but quietly skips its protocol pass.
set -u
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
FAILED=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; FAILED=1; fi; }
command -v docker >/dev/null 2>&1 || { echo "skip (docker not available)"; exit 0; }
CONFIG="$(cd "$ROOT" && POSTGRES_PASSWORD=x REDIS_PASSWORD=x AGENT_AUTH_TOKEN=x AUTHENTIK_SECRET_KEY=x AUTHENTIK_POSTGRES_PASSWORD=x \
  PALANTIR_API_READ_TOKEN=x PALANTIR_API_ADMIN_TOKEN=y docker compose --profile edge config --format json 2>/dev/null)"
check "compose config could be read" '[ -n "$CONFIG" ]'
RESULT="$(printf '%s' "$CONFIG" | python3 -c '
import json, sys
services = json.load(sys.stdin)["services"]
bad = []
for name in ("backend", "celery_worker", "celery_worker_transfer", "celery_worker_metrics", "celery_worker_core"):
    svc = services[name]
    if "ALL" in (svc.get("cap_drop") or []) and not {"SETUID", "SETGID"} <= set(svc.get("cap_add") or []):
        bad.append(name)
print(",".join(bad) or "none")')"
check "backend and workers that drop all capabilities keep SETUID and SETGID for tshark ($RESULT)" '[ "$RESULT" = none ]'
check "no service adds more than it needs" '! printf "%s" "$CONFIG" | grep -q "\"SYS_ADMIN\"\|\"NET_ADMIN\""'
exit "$FAILED"
