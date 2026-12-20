#!/usr/bin/env bash
# The nightly backup (deploy/systemd/palantir-backup.sh) and the documented restore, against a real throwaway
# postgres:16-alpine with no network: dumps are private, carry no metric samples, include the Authentik database,
# restore into an empty server, and a failed backup sends a notice and keeps the last good dump.
# "docker compose exec" is translated to the throwaway container; every other docker call is real.
# shellcheck disable=SC2034,SC2016  # variables and single-quoted conditions are read inside the eval of check()
set -u
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
FAILED=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; FAILED=1; [ ! -f "$WORK/out" ] || tail -n 15 "$WORK/out" | sed 's/^/     | /'; fi; }
command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1 || { echo "skip (docker not available)"; exit 0; }

WORK="$(mktemp -d)"
SOURCE="palantir-test-backup-src-$$"
TARGET="palantir-test-backup-dst-$$"
trap 'docker rm -f "$SOURCE" "$TARGET" >/dev/null 2>&1; rm -rf "$WORK"' EXIT
REAL_DOCKER="$(command -v docker)"
mkdir -p "$WORK/bin" "$WORK/backups" "$WORK/checkout"
cat > "$WORK/bin/docker" <<STUB
#!/bin/sh
# docker compose exec -T <service> <command...> runs in the test container; the service picks the database user.
if [ "\$1" = compose ]; then
  shift
  [ -f "$WORK/fail-\$3" ] && { echo "stub: \$3 is down" >&2; exit 1; }
  case "\$1 \$2" in
    "exec -T")
      service=\$3; shift 3
      case "\$service" in
        postgres) exec "$REAL_DOCKER" exec -i -e POSTGRES_USER=palantir -e POSTGRES_DB=palantir "$SOURCE" "\$@" ;;
        authentik-postgres) exec "$REAL_DOCKER" exec -i -e POSTGRES_USER=authentik -e POSTGRES_DB=authentik "$SOURCE" "\$@" ;;
      esac ;;
    "ps --status") cat "$WORK/running" ;;
  esac
  exit 0
fi
exec "$REAL_DOCKER" "\$@"
STUB
printf '#!/bin/sh\necho "logger $*" >> "%s/notices"\n' "$WORK" > "$WORK/bin/logger"
printf '#!/bin/sh\necho "curl $*" >> "%s/notices"\ncat >> "%s/curl-stdin"\n' "$WORK" "$WORK" > "$WORK/bin/curl"
chmod +x "$WORK/bin/"*
printf 'postgres\nauthentik-postgres\nbackend\n' > "$WORK/running"

start() {
  docker run -d --name "$1" --network none --tmpfs /var/lib/postgresql/data -v "$ROOT/sql:/sql:ro" \
    -e POSTGRES_USER=palantir -e POSTGRES_PASSWORD=scratch -e POSTGRES_DB=palantir postgres:16-alpine >/dev/null
  for _ in $(seq 60); do
    docker logs "$1" 2>&1 | grep -q "init process complete" && docker exec "$1" pg_isready -q -U palantir && return 0
    sleep 1
  done
}
q() { docker exec -e PGUSER="${3:-palantir}" -e PGDATABASE="${3:-palantir}" "$1" psql -X -tA -v ON_ERROR_STOP=1 -c "$2"; }
start "$SOURCE"; start "$TARGET"
docker exec -e PGUSER=palantir -e PGDATABASE=palantir "$SOURCE" sh /sql/migrate.sh >/dev/null
q "$SOURCE" "INSERT INTO monitored_nodes (hostname, collector_url) VALUES ('kept', 'http://h:20000');
  INSERT INTO metric_snapshots (node_id, category, data) SELECT id, 'system', '{}' FROM monitored_nodes;
  INSERT INTO audit_log (method, route, status) VALUES ('POST', '/x', 200);
  DELETE FROM system_alert_thresholds WHERE id = 'disk';" >/dev/null
add_authentik() { q "$1" "CREATE ROLE authentik LOGIN" >/dev/null && q "$1" "CREATE DATABASE authentik OWNER authentik" >/dev/null; }
add_authentik "$SOURCE"
q "$SOURCE" "CREATE TABLE users (name TEXT); INSERT INTO users VALUES ('operator1')" authentik >/dev/null

backup() { (cd "$WORK/checkout" && PATH="$WORK/bin:$PATH" PALANTIR_BACKUP_DIR="$WORK/backups" sh "$ROOT/deploy/systemd/palantir-backup.sh") > "$WORK/out" 2>&1; }
backup; CODE=$?
DAY="$(date +%F)"
check "the backup succeeds" '[ "$CODE" = 0 ] && [ -s "$WORK/backups/palantir-$DAY.dump" ]'
check "the dumps and their folder are readable only by their owner" \
  '[ "$(stat -c %a "$WORK/backups")" = 700 ] && [ "$(stat -c %a "$WORK/backups/palantir-$DAY.dump")" = 600 ] && [ "$(stat -c %a "$WORK/backups/authentik-$DAY.dump")" = 600 ]'
check "the Authentik database is backed up too" '[ -s "$WORK/backups/authentik-$DAY.dump" ]'

# The documented restore (docs/resilience.md): recreate each database empty, restore into it, then the stack's migrator.
restore() {  # $1 container
  local code=0
  docker exec -e POSTGRES_USER=palantir -e POSTGRES_DB=palantir "$1" sh -c 'dropdb -U "$POSTGRES_USER" --force --if-exists "$POSTGRES_DB" && createdb -U "$POSTGRES_USER" "$POSTGRES_DB"' || code=1
  docker exec -e POSTGRES_USER=authentik -e POSTGRES_DB=authentik "$1" sh -c 'dropdb -U "$POSTGRES_USER" --force --if-exists "$POSTGRES_DB" && createdb -U "$POSTGRES_USER" "$POSTGRES_DB"' || code=1
  docker exec -i -e POSTGRES_USER=palantir -e POSTGRES_DB=palantir "$1" sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --single-transaction' < "$WORK/backups/palantir-$DAY.dump" || code=1
  docker exec -i -e POSTGRES_USER=authentik -e POSTGRES_DB=authentik "$1" sh -c 'pg_restore -U "$POSTGRES_USER" -d "$POSTGRES_DB" --single-transaction' < "$WORK/backups/authentik-$DAY.dump" || code=1
  return "$code"
}
add_authentik "$TARGET"
q "$TARGET" "ALTER ROLE authentik CREATEDB" >/dev/null  # like the Authentik container's own superuser
q "$SOURCE" "ALTER ROLE authentik CREATEDB" >/dev/null
restore "$TARGET" > "$WORK/out" 2>&1; CODE=$?
check "both dumps restore into an empty server" '[ "$CODE" = 0 ]'
out="$(docker exec -e PGUSER=palantir -e PGDATABASE=palantir "$TARGET" sh /sql/migrate.sh 2>&1)"
check "the migrator then has nothing to apply" '! printf %s "$out" | grep -q applying'
check "hosts, audit log and Authentik users come back" \
  '[ "$(q "$TARGET" "SELECT count(*) FROM monitored_nodes WHERE hostname = '"'"'kept'"'"'")" = 1 ] && [ "$(q "$TARGET" "SELECT count(*) FROM audit_log")" = 1 ] && [ "$(q "$TARGET" "SELECT name FROM users" authentik)" = operator1 ]'
check "a deleted default threshold stays deleted after the restore" '[ "$(q "$TARGET" "SELECT count(*) FROM system_alert_thresholds WHERE id = '"'"'disk'"'"'")" = 0 ]'
check "metric samples are left out, their table is not" '[ "$(q "$TARGET" "SELECT count(*) FROM metric_snapshots")" = 0 ] && [ "$(q "$SOURCE" "SELECT count(*) FROM metric_snapshots")" = 1 ]'
restore "$TARGET" > "$WORK/out" 2>&1; CODE=$?
check "the same restore over a server that already has the data succeeds" '[ "$CODE" = 0 ] && [ "$(q "$TARGET" "SELECT count(*) FROM monitored_nodes")" = 1 ]'

printf 'postgres\nbackend\n' > "$WORK/running"; rm -f "$WORK/backups/authentik-$DAY.dump"
backup; CODE=$?
check "without the login stack running, the PALANTIR database is still backed up" '[ "$CODE" = 0 ] && [ ! -e "$WORK/backups/authentik-$DAY.dump" ]'

cp "$WORK/backups/palantir-$DAY.dump" "$WORK/good.dump"; touch "$WORK/fail-postgres"; : > "$WORK/notices"
ALERT_WEBHOOK_URL=https://hooks.example.invalid/x backup; CODE=$?
check "a failed backup fails the service" '[ "$CODE" != 0 ]'
check "a failed backup keeps the last good dump" 'cmp -s "$WORK/good.dump" "$WORK/backups/palantir-$DAY.dump" && ! ls "$WORK/backups" | grep -q part'
check "a failed backup is logged as an error and posted to the alert webhook" \
  'grep -q "^logger .*-p user.err" "$WORK/notices" && grep -q "https://hooks.example.invalid/x" "$WORK/curl-stdin"'
check "the webhook address is not on the command line, where any user can read it" '! grep -q "hooks.example.invalid" "$WORK/notices"'

: > "$WORK/curl-stdin"; echo 'ALERT_WEBHOOK_URL="https://hooks.example.invalid/quoted"' > "$WORK/checkout/.env"
( unset ALERT_WEBHOOK_URL; backup ) >/dev/null 2>&1
check "a quoted webhook address from .env is used without its quotes" \
  'grep -qx "url = \"https://hooks.example.invalid/quoted\"" "$WORK/curl-stdin"'
rm -f "$WORK/checkout/.env"

check "the unit runs this script" 'grep -q "^ExecStart=.*deploy/systemd/palantir-backup.sh" "$ROOT/deploy/systemd/palantir-backup.service"'
# In the code block that restores, the services are stopped first.
STOPPED_FIRST="$(awk '/^```/{stop=0; next} /docker compose stop/{stop=1} /^docker compose exec.*pg_restore/{print stop + 0; exit}' "$ROOT/docs/resilience.md")"
check "the restore steps stop the services before restoring" '[ "$STOPPED_FIRST" = 1 ]'
exit "$FAILED"
