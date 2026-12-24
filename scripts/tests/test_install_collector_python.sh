#!/usr/bin/env bash
# shellcheck disable=SC2034  # CODE is read inside the eval of check()
# The native installer needs Python 3.10 or newer with venv. A host without them is told what to install
# before anything is written. Only --dry-run is used, with a stand-in python3.
set -u
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
FAILED=0
check() { if eval "$2"; then echo "ok   $1"; else echo "FAIL $1"; FAILED=1; sed 's/^/     | /' "$WORK/out"; fi; }

mkdir -p "$WORK/bin"
REAL_PYTHON=$(command -v python3)
# Every interpreter name the installer may pick is a stand-in, so the host's real Pythons never decide a result.
# $FAKE says how they behave: "old" = all older than 3.10, "olddefault" = only plain python3 is old (Rocky 9, Amazon
# Linux 2023: python3 is 3.9, python3.12 is installed beside it), "novenv" = no venv module.
cat > "$WORK/bin/python3" <<STUB
#!/bin/sh
case "\$FAKE:\$(basename "\$0"):\$*" in
  old:*:*version_info*) exit 1 ;;
  olddefault:python3:*version_info*) exit 1 ;;
  novenv:*ensurepip*) exit 1 ;;
  novenv313:python3.13:*ensurepip*) exit 1 ;;
esac
exec "$REAL_PYTHON" "\$@"
STUB
chmod +x "$WORK/bin/python3"
for name in python3.13 python3.12 python3.11 python3.10; do ln -s python3 "$WORK/bin/$name"; done

install_dry() {
  env -u PALANTIR_MASTER_URL -u PALANTIR_ADVERTISE_URL -u PALANTIR_MASTER_CA PATH="$WORK/bin:$PATH" \
    PALANTIR_AGENT_TOKEN=0123456789abcdef0123456789abcdef "$@" \
    bash "$ROOT/scripts/Install-Collector-Service.sh" --dry-run > "$WORK/out" 2>&1
}

install_dry FAKE=old; CODE=$?
check "Python older than 3.10 is refused with what to install" \
  '[ "$CODE" -ne 0 ] && grep -q "Python 3.10 or newer" "$WORK/out" && ! grep -q "^+ install" "$WORK/out"'
install_dry FAKE=novenv; CODE=$?
check "a Python without venv is refused with the package to add" \
  '[ "$CODE" -ne 0 ] && grep -q "python3-venv" "$WORK/out" && ! grep -q "^+ install" "$WORK/out"'
install_dry FAKE=good; CODE=$?
check "a suitable Python goes ahead, the newest one first" '[ "$CODE" -eq 0 ] && grep -q "^+ python3.13 -m venv" "$WORK/out"'
install_dry FAKE=novenv313; CODE=$?
check "the newest Python has no venv module: the next one that does is used, not a refusal" \
  '[ "$CODE" -eq 0 ] && grep -q "^+ python3.12 -m venv" "$WORK/out" && ! grep -q "^+ python3.13 -m venv" "$WORK/out"'
install_dry FAKE=olddefault; CODE=$?
check "an old default python3 is passed over for a newer one installed beside it" \
  '[ "$CODE" -eq 0 ] && grep -q "^+ python3.13 -m venv" "$WORK/out" && ! grep -q "^+ python3 -m venv" "$WORK/out"'
check "the refusal names the Python it found and the Docker alternative" '
  install_dry FAKE=old; grep -q "python3 here is" "$WORK/out" && grep -q "Docker collector" "$WORK/out"'

exit "$FAILED"
