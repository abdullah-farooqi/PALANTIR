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
    if "ALL" in (svc.get("cap_drop") or []) and not {"SETUID", "SETGID", "KILL"} <= set(svc.get("cap_add") or []):
        bad.append(name)
print(",".join(bad) or "none")')"
check "backend and workers that drop all capabilities keep SETUID, SETGID and KILL (to stop it) for tshark ($RESULT)" '[ "$RESULT" = none ]'
check "no service adds more than it needs" '! printf "%s" "$CONFIG" | grep -q "\"SYS_ADMIN\"\|\"NET_ADMIN\""'
# Months unattended on one 16 GB server: no service may grow its logs or its memory without bound, and the
# application services report their own health.
LIMITS="$(printf '%s' "$CONFIG" | python3 -c '
import json, sys
services = json.load(sys.stdin)["services"]
bad = []
total = 0
for name, svc in services.items():
    opts = (svc.get("logging") or {}).get("options") or {}
    if not (opts.get("max-size") and opts.get("max-file")):
        bad.append(name + ":logs")
    if not svc.get("mem_limit"):
        bad.append(name + ":memory")
    total += int(svc.get("mem_limit") or 0)
for name in ("backend", "celery_worker", "celery_worker_transfer", "celery_worker_metrics", "celery_worker_core", "celery_beat"):
    if not (services[name].get("healthcheck") or {}).get("test"):
        bad.append(name + ":healthcheck")
if total > 15 * 2**30:
    bad.append("total memory limits %.1f GiB" % (total / 2**30))
print(",".join(bad) or "none")')"
check "every service rotates its logs and has a memory limit; the app services have health checks ($LIMITS)" '[ "$LIMITS" = none ]'
exit "$FAILED"
