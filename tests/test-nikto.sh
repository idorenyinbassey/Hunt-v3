#!/usr/bin/env bash
# Offline tests for autonomous Nikto execution and host-bound cookie config.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TMP="$(mktemp -d)"
LABEL="nikto-test-$$"
FAKEBIN="$TMP/bin"
FAKEHOME="$TMP/home"
mkdir -p "$FAKEBIN" "$FAKEHOME/nikto/program" "$ROOT/private/sessions/data" "$ROOT/private/sessions/metadata"
chmod 700 "$TMP" "$FAKEHOME"
printf 'example.test\n' > "$TMP/scope.txt"
cat > "$FAKEHOME/nikto/program/nikto.conf.default" <<'CONF'
NIKTODTD=templates/nikto.dtd
DEFAULTHTTPVER=1.1
UPDATES=yes
CONF
export NIKTO_AUDIT="$TMP/nikto.audit" NIKTO_MARKER="$TMP/nikto.called" NIKTO_CONFIG_PATHS="$TMP/config-paths"
cat > "$FAKEBIN/nikto" <<'NIKTO'
#!/usr/bin/env bash
config=""
output=""
args=("$@")
for ((i=0; i<${#args[@]}; i++)); do
  case "${args[$i]}" in
    -config) config="${args[$((i+1))]}" ;;
    -output) output="${args[$((i+1))]}" ;;
  esac
done
[ -n "$config" ] && [ -f "$config" ] || exit 81
for arg in "${args[@]}"; do
  case "$arg" in *fake-cookie-value*|*theme=dark*) exit 86 ;; esac
done
printf "%s\\n" "$config" >> "$NIKTO_CONFIG_PATHS"
grep -q '^UPDATES=no$' "$config" || exit 82
for required in -host -port -ssl -nointeractive -nocheck -maxtime -Pause -timeout -Tuning; do
  found=0
  for arg in "${args[@]}"; do [ "$arg" = "$required" ] && found=1; done
  [ "$found" -eq 1 ] || exit 83
done
if [ "${EXPECT_COOKIE:-0}" = "1" ]; then
  grep -q 'STATIC-COOKIE="sessionid=fake-cookie-value";"theme=dark"' "$config" || exit 84
else
  ! grep -q '^STATIC-COOKIE=' "$config" || exit 85
fi
printf 'called\n' > "$NIKTO_MARKER"
printf '+ /: X-Frame-Options header is missing\n+ Server: example\n' > "$output"
NIKTO
cat > "$FAKEBIN/age" <<'AGE'
#!/usr/bin/env bash
[ "${1:-}" = "-d" ] || exit 1
cat "$FAKE_SESSION_JSON"
AGE
chmod 700 "$FAKEBIN/nikto" "$FAKEBIN/age"

cleanup() {
  rm -rf "$ROOT/targets/$LABEL" "$ROOT/runs/$LABEL" "$TMP"
  rm -f "$ROOT/private/sessions/data/$LABEL.age" "$ROOT/private/sessions/metadata/$LABEL.meta"
}
trap cleanup EXIT

mkdir -p "$ROOT/private/ai" "$ROOT/targets/$LABEL"
printf 'fake-age-ciphertext\n' > "$ROOT/private/sessions/data/$LABEL.age"
printf 'label=%s\nhost=example.test\npayload_version=1\n' "$LABEL" > "$ROOT/private/sessions/metadata/$LABEL.meta"
printf '{"version":1,"label":"%s","host":"example.test","cookie":"Cookie: sessionid=fake-cookie-value; theme=dark"}\n' "$LABEL" > "$TMP/session.json"
export FAKE_SESSION_JSON="$TMP/session.json"

# Unauthenticated mode: one host, bounded safe tuning, no interactive prompts.
PATH="$FAKEBIN:$PATH" HOME="$FAKEHOME" HUNT_SCOPE_FILE="$TMP/scope.txt" \
  HUNT_AI_AUTONOMOUS=1 bash "$ROOT/modules/nikto.sh" example.test "$LABEL" >"$TMP/noauth.out" 2>&1 || { cat "$TMP/noauth.out"; echo "FAIL: unauthenticated Nikto invocation failed"; exit 1; }
[ -f "$NIKTO_MARKER" ] || { cat "$TMP/noauth.out"; echo "FAIL: fake Nikto was not called"; exit 1; }
[ "$(find "$ROOT/runs/$LABEL" -path '*/nikto/.status' -type f -exec cat {} \; | tail -n1)" = "SUCCESS" ] || {
  echo "FAIL: unauthenticated Nikto stage not successful"; exit 1;
}

PYTHONPATH="$ROOT/ai" python3 - "$LABEL" <<'PYEOF'
import sys
from findings import collect
found = collect(sys.argv[1], "example.test")
assert any(item["tool"] == "nikto" and item["severity"] == "candidate" for item in found.values())
PYEOF

# Authenticated mode: decrypted cookie must be confined to private config and never argv.
rm -f "$NIKTO_MARKER"
export EXPECT_COOKIE=1
PATH="$FAKEBIN:$PATH" HOME="$FAKEHOME" HUNT_SCOPE_FILE="$TMP/scope.txt" \
  HUNT_AI_AUTONOMOUS=1 bash "$ROOT/modules/nikto.sh" example.test "$LABEL" --auth >"$TMP/auth.out" 2>&1 || { cat "$TMP/auth.out"; echo "FAIL: authenticated Nikto invocation failed"; exit 1; }
[ -f "$NIKTO_MARKER" ] || { cat "$TMP/auth.out"; echo "FAIL: authenticated fake Nikto was not called"; exit 1; }
while IFS= read -r config_path; do
  [ ! -e "$config_path" ] || { echo "FAIL: temporary Nikto config was not removed"; exit 1; }
done < "$NIKTO_CONFIG_PATHS"

# Exact host binding is mandatory.
printf 'host=other.example.test\n' > "$ROOT/private/sessions/metadata/$LABEL.meta"
rm -f "$NIKTO_MARKER"
if PATH="$FAKEBIN:$PATH" HOME="$FAKEHOME" HUNT_SCOPE_FILE="$TMP/scope.txt" \
  HUNT_AI_AUTONOMOUS=1 bash "$ROOT/modules/nikto.sh" example.test "$LABEL" --auth >"$TMP/wrong-host.out" 2>&1; then
  echo "FAIL: wrong-host session was accepted"; exit 1
fi
[ ! -f "$NIKTO_MARKER" ] || { echo "FAIL: Nikto ran with a wrong-host session"; exit 1; }

echo "Nikto tests: 3 passed, 0 failed"
