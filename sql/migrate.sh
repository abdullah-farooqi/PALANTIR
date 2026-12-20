#!/bin/sh
# Brings the PALANTIR database up to date: sql/init.sql once, then each sql/migrations/*.sql in name order.
# Every file it applies is recorded in palantir_schema_migrations and skipped on later runs, so data
# statements never replay. Connection comes from the standard PGHOST, PGUSER, PGPASSWORD and PGDATABASE.
# Run by the one-shot "migrate" service in docker-compose.yml before the backend and workers start.
set -eu
cd "$(dirname "$0")"
export PGOPTIONS="${PGOPTIONS:-} -c client_min_messages=warning"  # no "already exists, skipping" notices

run() { psql -X -q -v ON_ERROR_STOP=1 "$@"; }
applied() { [ "$(run -tA -c "SELECT 1 FROM palantir_schema_migrations WHERE version = '$1'")" = 1 ]; }
apply() {  # $1 version, $2 file, then extra psql options
  name=$1 file=$2
  shift 2
  case "$name" in *[!A-Za-z0-9_.-]*) echo "migrate: refusing file name '$name'" >&2; exit 1 ;; esac
  echo "migrate: applying $name"
  # A migration is not one transaction: it may hold statements that cannot run in one. Each is safe to run
  # twice, so one that fails halfway is simply applied again on the next start.
  run "$@" -f "$file" -c "INSERT INTO palantir_schema_migrations (version) VALUES ('$name') ON CONFLICT DO NOTHING"
}

run -c "CREATE TABLE IF NOT EXISTS palantir_schema_migrations (version TEXT PRIMARY KEY, applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW())"

if ! applied init.sql; then
  if [ "$(run -tA -c "SELECT to_regclass('public.monitored_nodes') IS NOT NULL")" = t ]; then
    # A database made before this runner existed: its default rows went in long ago, and one an operator
    # deleted must stay deleted. init.sql still runs once to add any table or column it lacks.
    run -c "INSERT INTO palantir_schema_migrations (version) VALUES ('seed-defaults') ON CONFLICT DO NOTHING"
  fi
  # One transaction: a first install cut off halfway must leave no table behind, or the rerun would take it for an
  # old database and never add the default alert rules.
  apply init.sql init.sql -1
fi

count=0
for file in migrations/*.sql; do
  [ -f "$file" ] || continue
  name=$(basename "$file")
  applied "$name" && continue
  apply "$name" "$file"
  count=$((count + 1))
done
echo "migrate: schema up to date ($count new migration files applied)"
