#!/bin/sh
# Nightly dumps of the PALANTIR database and, when the login stack runs, the Authentik database. Run by
# palantir-backup.service from the checkout. Restore steps: docs/resilience.md.
# Dumps are readable only by their owner (they hold host keys and the audit log). Metric samples are left out:
# they are a rolling 24-hour buffer the next polls refill. A failure is logged as an error and posted to
# ALERT_WEBHOOK_URL (environment or .env) when it is set; the last good dump is kept.
set -eu
umask 077
DIR=${PALANTIR_BACKUP_DIR:-/var/backups/palantir}
KEEP_DAYS=${PALANTIR_BACKUP_KEEP_DAYS:-7}
DAY=$(date +%F)

notify_failure() {
  message="PALANTIR backup failed on $(hostname) at $(date '+%F %T'); the last good dump is kept in ${DIR}."
  logger -t palantir-backup -p user.err "$message" 2>/dev/null || echo "$message" >&2
  webhook=${ALERT_WEBHOOK_URL:-$(sed -n "s/^ALERT_WEBHOOK_URL=//p" .env 2>/dev/null | tail -n1 | tr -d "\"'\r")}
  # The address is a secret: curl reads it from stdin, so it never shows in the process list.
  [ -z "$webhook" ] || printf 'url = "%s"\n' "$webhook" |
    curl -fsS -m 20 -H 'Content-Type: application/json' --data "{\"text\": \"${message}\"}" -K - >/dev/null || true
}
on_exit() {
  status=$?
  [ "$status" = 0 ] || { rm -f "$DIR"/*.part; notify_failure; }
  exit "$status"
}
trap on_exit EXIT

# $1 compose service, $2 file name prefix, rest pg_dump options. Written to .part first, so a failed dump never
# replaces or looks like a good backup. The container's own POSTGRES_USER and POSTGRES_DB name the database.
dump() {
  service=$1 file="$DIR/$2-$DAY.dump"
  shift 2
  docker compose exec -T "$service" sh -c 'pg_dump -U "$POSTGRES_USER" -Fc "$@" "$POSTGRES_DB"' pg_dump "$@" > "$file.part"
  mv "$file.part" "$file"
}

mkdir -p "$DIR"
chmod 700 "$DIR"
dump postgres palantir --exclude-table-data='metric_snapshots*'
if docker compose ps --status running --services | grep -qx authentik-postgres; then
  dump authentik-postgres authentik
fi
chmod 600 "$DIR"/*.dump  # dumps made before this script were readable by every local user
find "$DIR" -name '*.dump' -mtime +"$KEEP_DAYS" -delete
