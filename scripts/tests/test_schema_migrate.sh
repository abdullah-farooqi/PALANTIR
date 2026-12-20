#!/usr/bin/env bash
# sql/migrate.sh against a real, throwaway postgres:16-alpine (no network): a fresh install gets every column the
# models declare, a second run applies nothing, a deleted default stays deleted, a new migration file is picked
# up, and databases made the old ways (compose with init.sql only; the old setup script) upgrade.
# shellcheck disable=SC2034,SC2016  # variables and single-quoted conditions are read inside the eval of check()
set -u
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
FAILED=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; FAILED=1; fi; }
command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 || { echo "skip (docker not available)"; exit 0; }

# The schema an install had before the runner existed.
OLD_INIT_COMMIT=222293a
MODEL_IMAGE="${PALANTIR_TEST_IMAGE:-palantir-backend:test}"
WORK="$(mktemp -d)"
C="palantir-test-migrate-$$"
trap 'docker rm -f "$C" >/dev/null 2>&1; rm -rf "$WORK"' EXIT
cp -R "$ROOT/sql" "$WORK/sql"
chmod -R a+rX "$WORK"

docker run -d --name "$C" --network none --tmpfs /var/lib/postgresql/data -v "$WORK/sql:/sql:ro" \
  -e POSTGRES_USER=palantir -e POSTGRES_PASSWORD=scratch -e POSTGRES_DB=palantir postgres:16-alpine >/dev/null
for _ in $(seq 60); do
  docker logs "$C" 2>&1 | grep -q "init process complete" && docker exec "$C" pg_isready -q -U palantir && break
  sleep 1
done

q() { docker exec -e PGUSER=palantir -e PGDATABASE="$1" "$C" psql -X -tA -v ON_ERROR_STOP=1 -c "$2"; }
migrate() { docker exec -e PGUSER=palantir -e PGDATABASE="$1" "$C" sh /sql/migrate.sh 2>&1; }
has_column() { [ "$(q "$1" "SELECT count(*) FROM information_schema.columns WHERE table_name='$2' AND column_name='$3'")" = 1 ]; }
finding_columns_exist() {
  has_column "$1" metric_snapshots cpu_user_pct && has_column "$1" metric_snapshots net_rx_bps \
    && has_column "$1" monitored_nodes collector_version && has_column "$1" monitored_nodes clock_offset_seconds \
    && [ "$(q "$1" "SELECT to_regclass('public.pcap_threat_intel_cache') IS NOT NULL")" = t ]
}

MODEL_COLUMNS=""
if docker image inspect "$MODEL_IMAGE" >/dev/null 2>&1; then
  MODEL_COLUMNS="$(docker run --rm --network none -v "$ROOT/backend:/app:ro" -w /app -e PYTHONDONTWRITEBYTECODE=1 \
    "$MODEL_IMAGE" python -c '
import models
for table in models.Base.metadata.tables.values():
    for column in table.columns:
        print(f"{table.name} {column.name}")' | sort)"
fi
missing_model_columns() {  # prints "table column" for each model column the database lacks
  [ -n "$MODEL_COLUMNS" ] || return 0
  comm -23 <(printf '%s\n' "$MODEL_COLUMNS") <(q "$1" "SELECT table_name || ' ' || column_name FROM information_schema.columns WHERE table_schema='public'" | sort)
}

# A first install cut off halfway (power, disk) leaves nothing behind, so the rerun still adds the default rules.
q palantir "CREATE DATABASE cutoff" >/dev/null
printf '\nSELECT 1/0;\n' >> "$WORK/sql/init.sql"
migrate cutoff >/dev/null; rc=$?
cp "$ROOT/sql/init.sql" "$WORK/sql/init.sql"
check "a first install that fails halfway reports it and leaves no half-made tables" \
  '[ "$rc" != 0 ] && [ "$(q cutoff "SELECT to_regclass('\''public.monitored_nodes'\'') IS NULL")" = t ]'
migrate cutoff >/dev/null
check "and the rerun has the default alert thresholds" '[ "$(q cutoff "SELECT count(*) FROM system_alert_thresholds")" -gt 0 ]'

# Fresh install.
out="$(migrate palantir)"; rc=$?
check "a fresh install migrates" '[ "$rc" = 0 ]'
check "a fresh install has the columns and table init.sql alone lacked" 'finding_columns_exist palantir'
if [ -n "$MODEL_COLUMNS" ]; then
  MISSING="$(missing_model_columns palantir | tr '\n' ',')"
  check "a fresh install has every column the models declare (missing: ${MISSING:-none})" '[ -z "$MISSING" ]'
else
  echo "skip model columns ($MODEL_IMAGE not built)"
fi
check "every migration file is recorded" '[ "$(q palantir "SELECT count(*) FROM palantir_schema_migrations WHERE version LIKE '"'"'2%.sql'"'"'")" = "$(ls "$WORK"/sql/migrations/*.sql | wc -l)" ]'
check "a fresh install has the default thresholds" '[ "$(q palantir "SELECT count(*) FROM system_alert_thresholds")" -ge 6 ]'

q palantir "DELETE FROM system_alert_thresholds WHERE id IN ('disk', 'packets'); DELETE FROM pcap_ioc_allowlist WHERE pattern = '*.local'" >/dev/null
out="$(migrate palantir)"; rc=$?
check "a second run applies nothing" '[ "$rc" = 0 ] && ! printf %s "$out" | grep -q applying'
check "deleted default thresholds and allowlist entries stay deleted" \
  '[ "$(q palantir "SELECT count(*) FROM system_alert_thresholds WHERE id IN ('"'"'disk'"'"', '"'"'packets'"'"')")" = 0 ] && [ "$(q palantir "SELECT count(*) FROM pcap_ioc_allowlist WHERE pattern = '"'"'*.local'"'"'")" = 0 ]'

printf 'CREATE TABLE IF NOT EXISTS migrate_test_marker (id INT);\n' > "$WORK/sql/migrations/29991231_test_marker.sql"
chmod a+r "$WORK/sql/migrations/29991231_test_marker.sql"
out="$(migrate palantir)"
check "a new migration file is applied on the next run, and only it" '[ "$(printf %s "$out" | grep -c applying)" = 1 ] && [ "$(q palantir "SELECT to_regclass('"'"'public.migrate_test_marker'"'"') IS NOT NULL")" = t ]'
rm -f "$WORK/sql/migrations/29991231_test_marker.sql"

printf 'SELECT 1/0;\n' > "$WORK/sql/migrations/29991231_broken.sql"
chmod a+r "$WORK/sql/migrations/29991231_broken.sql"
out="$(migrate palantir)"; rc=$?
check "a failing migration stops the runner and is not recorded" '[ "$rc" != 0 ] && [ "$(q palantir "SELECT count(*) FROM palantir_schema_migrations WHERE version = '"'"'29991231_broken.sql'"'"'")" = 0 ]'
rm -f "$WORK/sql/migrations/29991231_broken.sql"

# Upgrades from the schema an install had before the runner.
if OLD_INIT="$(git -C "$ROOT" show "$OLD_INIT_COMMIT:sql/init.sql" 2>/dev/null)"; then
  for db in compose_only old_setup; do
    q palantir "CREATE DATABASE $db" >/dev/null
    printf '%s\n' "$OLD_INIT" | docker exec -i -e PGUSER=palantir -e PGDATABASE=$db "$C" psql -X -q -v ON_ERROR_STOP=1 >/dev/null 2>&1
    if [ "$db" = old_setup ]; then  # the old setup script ran every migration on every run, recording none
      for m in "$WORK"/sql/migrations/*.sql; do
        docker exec -e PGUSER=palantir -e PGDATABASE=$db "$C" psql -X -q -v ON_ERROR_STOP=1 -f "/sql/migrations/$(basename "$m")" >/dev/null 2>&1
      done
    fi
    q $db "INSERT INTO monitored_nodes (hostname, collector_url) VALUES ('kept', 'http://h:20000'); DELETE FROM system_alert_thresholds WHERE id IN ('disk', 'packets')" >/dev/null
    out="$(migrate $db)"; rc=$?
    check "$db: an existing database upgrades" '[ "$rc" = 0 ] && finding_columns_exist $db'
    if [ -n "$MODEL_COLUMNS" ]; then
      MISSING="$(missing_model_columns $db | tr '\n' ',')"
      check "$db: the upgraded database has every column the models declare (missing: ${MISSING:-none})" '[ -z "$MISSING" ]'
    fi
    check "$db: its data is kept and deleted defaults stay deleted" \
      '[ "$(q $db "SELECT count(*) FROM monitored_nodes WHERE hostname = '"'"'kept'"'"'")" = 1 ] && [ "$(q $db "SELECT count(*) FROM system_alert_thresholds WHERE id IN ('"'"'disk'"'"', '"'"'packets'"'"')")" = 0 ]'
    out="$(migrate $db)"
    check "$db: the next run applies nothing" '! printf %s "$out" | grep -q applying'
  done
else
  echo "skip upgrade (commit $OLD_INIT_COMMIT not in this clone; fetch full history)"
fi

# Compose runs the migrator before anything that uses the database, and nothing else applies SQL.
CONFIG="$(cd "$ROOT" && POSTGRES_PASSWORD=x REDIS_PASSWORD=x AGENT_AUTH_TOKEN=x AUTHENTIK_SECRET_KEY=x AUTHENTIK_POSTGRES_PASSWORD=x \
  PALANTIR_API_READ_TOKEN=x PALANTIR_API_ADMIN_TOKEN=y docker compose config --format json 2>/dev/null)"
RESULT="$(printf '%s' "$CONFIG" | python3 -c '
import json, sys
services = json.load(sys.stdin)["services"]
bad = [name for name in ("backend", "celery_worker", "celery_worker_transfer", "celery_worker_metrics", "celery_worker_core", "celery_beat")
       if (services[name].get("depends_on") or {}).get("migrate", {}).get("condition") != "service_completed_successfully"]
if any("docker-entrypoint-initdb.d" in str(v) for v in services["postgres"].get("volumes", [])):
    bad.append("postgres runs init.sql itself")
print(",".join(bad) or "none")')"
check "backend, workers and beat wait for the migrator ($RESULT)" '[ "$RESULT" = none ]'
check "the setup script leaves the schema to the migrator" '! grep -q "psql.*< *sql/init.sql\|sql/migrations/\*.sql" "$ROOT/scripts/Automatic-Master-Server-Setup.sh"'
exit "$FAILED"
