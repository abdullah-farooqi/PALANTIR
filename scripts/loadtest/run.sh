#!/usr/bin/env bash
# Fleet load test: 200 fake hosts, the real beat, Celery workers and API of a checkout, a throwaway Postgres and Redis.
# Everything runs on a private network with no way out; the running stack is not touched.
#
#   scripts/loadtest/run.sh [repo-path] [mixed|stress|smoke]
#
#   mixed   150 fast, 30 slow, 8 hot, 2 slow and hot, 10 dead hosts; 5 minutes (default)
#   stress  190 slow (10 of them hot) and 10 dead hosts; 8 minutes, long enough for a poll to outlive 300 s
#   smoke   12 hosts, 90 seconds; only shows the harness still works
#
# DURATION, HOSTS, OPERATORS and IMAGE (a backend image with the checkout's Python packages) override the defaults.
# repo-path may be an older checkout: its code, its sql/ and its docker-compose.yml worker commands are used.
set -euo pipefail
HERE="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd -- "${1:-$HERE/../..}" && pwd)"
case "${2:-mixed}" in
  mixed) hosts=fast=150,slow=30,hot=8,hotslow=2,dead=10 duration=300 ;;
  stress) hosts=slow=180,hotslow=10,dead=10 duration=480 ;;
  smoke) hosts=fast=8,slow=2,hot=1,dead=1 duration=90 ;;
  *) echo "usage: $0 [repo-path] [mixed|stress|smoke]" >&2; exit 2 ;;
esac
HOSTS=${HOSTS:-$hosts} DURATION=${DURATION:-$duration} OPERATORS=${OPERATORS:-10} IMAGE=${IMAGE:-palantir-backend:test}
RUN=palantir-lt-$$

cleanup() {
  status=$?
  if [ "$status" != 0 ]; then
    for c in $(docker ps -aq --filter "label=palantir-lt=$RUN"); do
      docker inspect -f '--- {{.Name}}' "$c"; docker logs --tail 15 "$c" 2>&1
    done
  fi
  docker ps -aq --filter "label=palantir-lt=$RUN" | xargs -r docker rm -f -v >/dev/null
  docker network rm "$RUN" >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 130' INT TERM

docker network create --internal "$RUN" >/dev/null
run=(docker run --network "$RUN" --label "palantir-lt=$RUN")
"${run[@]}" -d --name "$RUN-pg" --network-alias pg --tmpfs /var/lib/postgresql/data -v "$REPO/sql:/sql:ro" \
  -e POSTGRES_USER=palantir -e POSTGRES_PASSWORD=scratch -e POSTGRES_DB=palantir postgres:16-alpine >/dev/null
"${run[@]}" -d --name "$RUN-redis" --network-alias redis redis:7-alpine >/dev/null
for _ in $(seq 60); do docker exec "$RUN-pg" pg_isready -h 127.0.0.1 -U palantir >/dev/null 2>&1 && break; sleep 1; done
in_pg=(docker exec -e PGHOST=127.0.0.1 -e PGUSER=palantir -e PGPASSWORD=scratch -e PGDATABASE=palantir "$RUN-pg")
if [ -f "$REPO/sql/migrate.sh" ]; then
  "${in_pg[@]}" sh /sql/migrate.sh >/dev/null
else
  "${in_pg[@]}" sh -c 'for f in /sql/init.sql /sql/migrations/*.sql; do psql -X -q -v ON_ERROR_STOP=1 -f "$f" >/dev/null 2>&1 || { echo "schema failed: $f"; exit 1; }; done'
fi

app=("${run[@]}" -v "$REPO/backend:/app:ro" -v "$HERE:/lt:ro" -w /app
  -e DATABASE_URL=postgresql+asyncpg://palantir:scratch@pg:5432/palantir
  -e SYNC_DATABASE_URL=postgresql+psycopg://palantir:scratch@pg:5432/palantir
  -e REDIS_URL=redis://redis:6379/0
  -e AGENT_AUTH_TOKEN=loadtest-agent-token-0123456789abcdef
  -e PALANTIR_API_ADMIN_TOKEN=loadtest-admin-token-0123456789abcdef
  -e PCAP_STORAGE_DIR=/tmp/evidence -e PCAP_FOLLOWUP_SECONDS=0
  -e PCAP_THREAT_FEEDS_ENABLED=false -e PCAP_DETECTION_RULES_ENABLED=false
  -e PYTHONDONTWRITEBYTECODE=1)
"${app[@]}" -d --name "$RUN-fake" --network-alias fake "$IMAGE" \
  python -m uvicorn fake_collector:app --app-dir /lt --host 0.0.0.0 --port 20000 --log-level warning --no-access-log >/dev/null
"${app[@]}" --rm "$IMAGE" python /lt/drive.py seed "$HOSTS"
"${app[@]}" -d --name "$RUN-api" --network-alias backend "$IMAGE" \
  uvicorn main:app --host 0.0.0.0 --port 8000 --log-level warning >/dev/null

# The checkout's own worker and beat commands, beat last. The packet-analysis worker has nothing to do here.
commands=$(sed -nE 's/^ +command: (celery .*)$/\1/p' "$REPO/docker-compose.yml" | grep -v -- '-Q pcap_analysis' |
  sed -E 's/\$\{[A-Z_]+:-([^}]*)\}/\1/g; s/ beat / beat -s \/tmp\/beat-schedule /' | awk '/ beat /{beat=$0; next} {print} END {print beat}')
[ "$(grep -c . <<<"$commands")" -ge 2 ] || { echo "no celery commands found in $REPO/docker-compose.yml" >&2; exit 1; }
n=0
while read -r command; do
  n=$((n + 1))
  "${app[@]}" -d --name "$RUN-celery$n" "$IMAGE" sh -c "exec $command" >/dev/null
done <<<"$commands"

echo "load test: $REPO, hosts $HOSTS, ${DURATION}s, $OPERATORS operators" >&2
"${app[@]}" --rm "$IMAGE" python /lt/drive.py measure "$DURATION" "$OPERATORS"

logs=$(for i in $(seq "$n"); do docker logs "$RUN-celery$i" 2>&1; done)
echo "[worker log]"
for kind in fast slow hot hotslow dead; do
  echo "  collections cut off or failed, $kind hosts: $(grep -c "(lt-$kind-[0-9]*) collection failed" <<<"$logs" || true)"
done
echo "  tracebacks: $(grep -c '^Traceback' <<<"$logs" || true)"
echo "  api tracebacks: $(docker logs "$RUN-api" 2>&1 | grep -c '^Traceback' || true)"
