#!/usr/bin/env bash
# Releases are reproducible and reversible: every Python package is pinned to one version, the manual build script
# never moves "latest" and never publishes uncommitted code, the collector image carries its version, and the master
# setup records the exact backend image it runs (and the one before it, for going back).
# Docker and git are stand-ins, so nothing is built, pulled or pushed.
# shellcheck disable=SC2034,SC2016  # variables and single-quoted conditions are read inside the eval of check()
set -u
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
FAILED=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; FAILED=1; [ ! -f "$WORK/out" ] || tail -n 15 "$WORK/out" | sed 's/^/     | /'; fi; }

# ── pinned Python packages ──
UNPINNED="$(python3 - "$ROOT/backend" <<'PY'
import re, sys
from pathlib import Path
root = Path(sys.argv[1])
name = lambda s: re.sub(r"[-_.]+", "-", re.split(r"[\[<>=!~; ]", s, 1)[0]).lower()
pins = {}
for line in (root / "constraints.txt").read_text().splitlines():
    line = line.split("#")[0].strip()
    if line:
        assert "==" in line, line
        pins[name(line)] = line
missing = []
for f in ("requirements.txt", "requirements-dev.txt"):
    for line in (root / f).read_text().splitlines():
        line = line.split("#")[0].strip()
        if line and not line.startswith("-") and name(line) not in pins:
            missing.append(name(line))
print(",".join(missing) or "none")
PY
)"
check "constraints.txt pins every backend requirement to one version (unpinned: $UNPINNED)" '[ "$UNPINNED" = none ]'
check "requirements.txt installs under the pins" 'grep -qx -- "-c constraints.txt" "$ROOT/backend/requirements.txt"'
check "the image build copies the pins in both install stages" '[ "$(grep -c "^COPY .*constraints.txt" "$ROOT/backend/Dockerfile")" = 2 ]'
check "the dependency audit reads the pinned versions" 'grep -q "pip-audit .*backend/constraints.txt" "$ROOT/.github/workflows/ci.yml"'
check "CI builds the collector with its version" 'grep -q "docker build .*--build-arg APP_VERSION=" "$ROOT/.github/workflows/ci.yml"'

# ── manual build script ──
mkdir -p "$WORK/bin"
cat > "$WORK/bin/docker" <<'STUB'
#!/bin/sh
echo "docker $*" >> "$STATE/calls.log"
exit 0
STUB
cat > "$WORK/bin/git" <<'STUB'
#!/bin/sh
case "$*" in
  "rev-parse --short HEAD") echo abc1234 ;;
  "rev-parse --abbrev-ref HEAD") cat "$STATE/branch" ;;
  "status --porcelain") cat "$STATE/dirty" 2>/dev/null ;;
esac
exit 0
STUB
chmod +x "$WORK/bin/"*
export STATE="$WORK/state"
build() {  # $1 = branch, $2 = dirty or clean, rest = arguments
  rm -rf "$STATE"; mkdir -p "$STATE"; : > "$STATE/calls.log"
  echo "$1" > "$STATE/branch"; [ "$2" = clean ] || echo " M backend/main.py" > "$STATE/dirty"
  shift 2
  PATH="$WORK/bin:$PATH" bash "$ROOT/scripts/Automatic-Build-And-Push-Docker-Image.sh" "$@" > "$WORK/out" 2>&1
}
build main clean; CODE=$?
check "on main with no tag, nothing named latest is pushed" '[ "$CODE" = 0 ] && grep -q "^docker push " "$STATE/calls.log" && ! grep -qE "^docker push .*:latest$" "$STATE/calls.log"'
check "the collector build carries its version" 'grep -qE "^docker build .*--build-arg APP_VERSION=[^ ]+ .*\./agent$" "$STATE/calls.log"'
build main clean --tag 1.2.3 --allow-latest; CODE=$?
check "--allow-latest no longer exists" '[ "$CODE" != 0 ] && ! grep -q "^docker push" "$STATE/calls.log"'
build main clean --tag 1.2.3
check "a version tag is pushed as that version and the commit" 'grep -qE "^docker push .*palantir-backend:1.2.3$" "$STATE/calls.log" && grep -qE "^docker push .*palantir-backend:abc1234$" "$STATE/calls.log"'
build main dirty --tag 1.2.3; CODE=$?
check "uncommitted changes are never pushed" '[ "$CODE" != 0 ] && ! grep -q "^docker push" "$STATE/calls.log"'
build main dirty --build-only; CODE=$?
check "uncommitted changes can still be built locally" '[ "$CODE" = 0 ] && grep -q "^docker build" "$STATE/calls.log"'

# ── the master records the exact image it runs ──
cat > "$WORK/bin/docker" <<'STUB'
#!/bin/sh
case "$*" in
  "image inspect --format "*) cat "$STATE/digests" 2>/dev/null; [ -s "$STATE/digests" ] ;;
  *) exit 0 ;;
esac
STUB
{ echo 'GREEN=; YELLOW=; NC=; cd "$1"'
  sed -n '/^setting() {/,/^}/p; /^save_setting() {/,/^}/p; /^record_backend_image() {/,/^}/p' "$ROOT/scripts/Automatic-Master-Server-Setup.sh"
  echo 'record_backend_image "$2"'
} > "$WORK/record.sh"
mkdir -p "$WORK/install"
record() { printf '%s\n' "$2" > "$STATE/digests"; env -u PALANTIR_BACKEND_IMAGE PATH="$WORK/bin:$PATH" bash "$WORK/record.sh" "$WORK/install" "$1" > "$WORK/out" 2>&1; }
image_is() { [ "$(sed -n 's/^PALANTIR_BACKEND_IMAGE=//p' "$WORK/install/.env")" = "$1" ]; }
previous_is() { [ "$(sed -n 's/^PALANTIR_BACKEND_IMAGE_PREVIOUS=//p' "$WORK/install/.env")" = "$1" ]; }
rm -rf "$STATE"; mkdir -p "$STATE"; printf 'OTHER=keep\n' > "$WORK/install/.env"
check "setup has a step that records the image" 'grep -q "^record_backend_image \"\${BACKEND_IMAGE}\"" "$ROOT/scripts/Automatic-Master-Server-Setup.sh"'
record example/palantir-backend:latest "$(printf 'other/mirror@sha256:%064d\nexample/palantir-backend@sha256:%064d' 1 2)"
check "a pulled image is recorded by its digest from the same repository" 'image_is "example/palantir-backend@sha256:$(printf %064d 2)" && grep -qx OTHER=keep "$WORK/install/.env"'
record example/palantir-backend:1.3.0 "$(printf 'example/palantir-backend@sha256:%064d' 3)"
check "an upgrade keeps the image before it for going back" 'image_is "example/palantir-backend@sha256:$(printf %064d 3)" && previous_is "example/palantir-backend@sha256:$(printf %064d 2)"'
record "example/palantir-backend@sha256:$(printf %064d 3)" "$(printf 'example/palantir-backend@sha256:%064d' 3)"
check "running setup again changes nothing" 'image_is "example/palantir-backend@sha256:$(printf %064d 3)" && previous_is "example/palantir-backend@sha256:$(printf %064d 2)"'
record palantir-backend:dev ""
check "a locally built image (no digest) is left as it is" 'image_is "example/palantir-backend@sha256:$(printf %064d 3)"'
exit "$FAILED"
