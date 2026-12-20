#!/usr/bin/env bash
# The login front door (Caddyfile) serves the dashboard to signed-in people, gives each the token of their group,
# and names them to the backend. Authentik and the backend are stand-ins; Caddy and the Caddyfile are real.
set -u
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
NET=palantir-front-door-$$
WORK=$(mktemp -d)
FAILED=0
cleanup() {
  docker rm -f "$NET-door" "$NET-backend" "$NET-auth" >/dev/null 2>&1
  docker network rm "$NET" >/dev/null 2>&1
  rm -rf "$WORK"
}
trap cleanup EXIT
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; FAILED=1; fi; }

mkdir -p "$WORK/frontend/dist"
chmod 755 "$WORK"
echo '<title>PALANTIR dashboard</title>' > "$WORK/frontend/dist/index.html"
cat > "$WORK/backend.caddy" <<'CADDY'
:8000 {
	respond "auth={header.Authorization} actor={header.X-Palantir-Actor} path={path}"
}
CADDY
# signed in when the cookie names a group
cat > "$WORK/auth.caddy" <<'CADDY'
:9000 {
	@admin header Cookie group=admin
	@read header Cookie group=read
	header @admin X-Authentik-Groups palantir-admin
	header @read X-Authentik-Groups palantir-read
	header X-Authentik-Username alice
	respond @admin 200
	respond @read 200
	respond "sign in" 401
}
CADDY

docker network create "$NET" >/dev/null || exit 1
docker run -d --name "$NET-backend" --network "$NET" --network-alias backend -v "$WORK/backend.caddy:/etc/caddy/Caddyfile:ro" caddy:2-alpine >/dev/null
docker run -d --name "$NET-auth" --network "$NET" --network-alias authentik-server -v "$WORK/auth.caddy:/etc/caddy/Caddyfile:ro" caddy:2-alpine >/dev/null
docker run -d --name "$NET-door" --network "$NET" -p 127.0.0.1::8443 \
  -e PALANTIR_HTTP_PORT=8080 -e PALANTIR_HTTPS_PORT=8443 -e PALANTIR_API_ADMIN_TOKEN=admin-token \
  -e PALANTIR_API_READ_TOKEN=read-token \
  -v "$ROOT/Caddyfile:/etc/caddy/Caddyfile:ro" -v "$WORK/frontend:/srv/frontend:ro" caddy:2-alpine >/dev/null
PORT=$(docker port "$NET-door" 8443/tcp | head -n1 | sed 's/.*://')

ask() { # <group or ""> <path> [curl args...]
  local group=$1 path=$2; shift 2
  curl -sk --max-time 5 --resolve "palantir.home.arpa:$PORT:127.0.0.1" ${group:+-H "Cookie: group=$group"} "$@" \
    -w ' [%{http_code}]' "https://palantir.home.arpa:$PORT$path"
}
for _ in $(seq 30); do ask admin / | grep -q '\[000\]' || break; sleep 1; done

check "a signed-in person gets the dashboard" 'ask read / | grep -q "PALANTIR dashboard"'
check "a deep link gets the dashboard too" 'ask read /hosts/7 | grep -q "PALANTIR dashboard"'
check "nobody signed in gets nothing" 'ask "" / | grep -q "sign in \[401\]"'
check "an admin calls the API with the admin token, under their own name" \
  'ask admin /api/v1/me | grep -q "auth=Bearer admin-token actor=alice"'
check "a reader gets the read token, whatever the browser sends" \
  'ask read /api/v1/me -H "Authorization: Bearer admin-token" -H "X-Palantir-Actor: mallory" | grep -q "auth=Bearer read-token actor=alice"'
check "the API docs still come from the backend" 'ask read /docs | grep -q "path=/docs"'

exit "$FAILED"
