#!/usr/bin/env bash
# Offline encrypted-session test. Uses a private copy of core/ so it never
# touches or deletes the operator's real session store.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TEST_ROOT="$(mktemp -d)"
pass=0; fail=0
check() { if [ "$1" -eq 0 ]; then echo "PASS: $2"; pass=$((pass+1)); else echo "FAIL: $2"; fail=$((fail+1)); fi; }
cleanup() { rm -rf "$TEST_ROOT"; }
trap cleanup EXIT

cp -R "$ROOT/core" "$TEST_ROOT/core"
mkdir -p "$TEST_ROOT/private/sessions/data" "$TEST_ROOT/private/sessions/metadata"
chmod 700 "$TEST_ROOT/private" "$TEST_ROOT/private/sessions" "$TEST_ROOT/private/sessions/data" "$TEST_ROOT/private/sessions/metadata"
LABEL="session-test-$$_${RANDOM}"
DATAFILE="$TEST_ROOT/private/sessions/data/$LABEL.age"
METAFILE="$TEST_ROOT/private/sessions/metadata/$LABEL.meta"

SECRET_VALUE="s3cr3t-cookie-value-does-not-leak"
COOKIE_JAR="$TEST_ROOT/cookies.txt"
printf 'example.test\tFALSE\t/\tTRUE\t0\tsessionid\t%s\n' "$SECRET_VALUE" > "$COOKIE_JAR"
chmod 600 "$COOKIE_JAR"
PASSPHRASE="correct-horse-battery-staple"

SET_OUT="$(mktemp)"
DELETE_OUT="$(mktemp)"
GET_OUT=""
WRONG_HOST_OUT=""
trap 'rm -f "$SET_OUT" "$DELETE_OUT" "$GET_OUT" "$WRONG_HOST_OUT"; cleanup' EXIT

# Pass paths as environment data, not interpolated Tcl source.
export HUNT_TEST_ROOT="$TEST_ROOT" HUNT_TEST_LABEL="$LABEL"
export HUNT_TEST_SECRET="$SECRET_VALUE" HUNT_TEST_PASSPHRASE="$PASSPHRASE" HUNT_TEST_COOKIE_JAR="$COOKIE_JAR"

expect -c '
  set timeout 15
  spawn bash -c "bash $env(HUNT_TEST_ROOT)/core/session.sh set-jar $env(HUNT_TEST_LABEL) example.test < $env(HUNT_TEST_COOKIE_JAR)"
  expect -re "(?i).*passphrase.*:"
  send "$env(HUNT_TEST_PASSPHRASE)\r"
  expect -re "(?i).*confirm passphrase.*:"
  send "$env(HUNT_TEST_PASSPHRASE)\r"
  expect eof
' >"$SET_OUT" 2>&1
if [ ! -f "$DATAFILE" ] || [ ! -f "$METAFILE" ]; then
  echo "FAIL: set: encrypted file and metadata were not created; expect transcript follows:"
  cat "$SET_OUT"
  exit 1
fi
check 0 "set: encrypted file and metadata created"

if grep -q "$SECRET_VALUE" "$DATAFILE" 2>/dev/null; then
  check 1 "set: plaintext secret does not appear in ciphertext"
else
  check 0 "set: plaintext secret does not appear in ciphertext"
fi

PERM="$(stat -c '%a' "$DATAFILE")"
check $([ "$PERM" = "600" ] && echo 0 || echo 1) "set: ciphertext file has 600 permissions (got $PERM)"

SHOW_OUT="$(HUNT_TEST_ROOT="$TEST_ROOT" bash -c 'source "$HUNT_TEST_ROOT/core/common.sh"; source "$HUNT_TEST_ROOT/core/logging.sh"; HUNT_ROOT="$HUNT_TEST_ROOT"; source "$HUNT_TEST_ROOT/core/session.sh"; session_show "$HUNT_TEST_LABEL"')"
check $(printf '%s' "$SHOW_OUT" | grep -q "^label=$LABEL$" && echo 0 || echo 1) "show: metadata contains the label"
check $(printf '%s' "$SHOW_OUT" | grep -q '^host=example.test$' && echo 0 || echo 1) "show: metadata displays the host binding"
check $(printf '%s' "$SHOW_OUT" | grep -q '^payload_version=2 && echo 0 || echo 1) "show: metadata marks encrypted payload version"
LIST_OUT="$(HUNT_TEST_ROOT="$TEST_ROOT" bash -c 'HUNT_ROOT="$HUNT_TEST_ROOT"; source "$HUNT_TEST_ROOT/core/common.sh"; source "$HUNT_TEST_ROOT/core/logging.sh"; source "$HUNT_TEST_ROOT/core/session.sh"; session_list')"
check $(printf '%s' "$LIST_OUT" | grep -qx "$LABEL" && echo 0 || echo 1) "list: shows the stored label"

# Decrypt with the expected host and verify that changing editable metadata
# cannot change the host stored inside the encrypted payload.
GET_OUT="$(mktemp)"
WRONG_HOST_OUT="$(mktemp)"
expect -c '
  set timeout 15
  spawn bash "$env(HUNT_TEST_ROOT)/core/session.sh" get "$env(HUNT_TEST_LABEL)" example.test
  expect -re "(?i).*passphrase.*:"
  send "$env(HUNT_TEST_PASSPHRASE)\r"
  expect -exact "Cookie: sessionid=$env(HUNT_TEST_SECRET)"
  expect eof
' >"$GET_OUT" 2>&1
check $(grep -q "$SECRET_VALUE" "$GET_OUT" && echo 0 || echo 1) "get: encrypted payload decrypts for its bound host"

sed -i 's/^host=.*/host=other.test/' "$METAFILE"
expect -c '
  set timeout 15
  spawn bash "$env(HUNT_TEST_ROOT)/core/session.sh" get "$env(HUNT_TEST_LABEL)" other.test
  expect -re "(?i).*passphrase.*:"
  send "$env(HUNT_TEST_PASSPHRASE)\r"
  expect eof
' >"$WRONG_HOST_OUT" 2>&1 || true
check $(grep -qi "host binding" "$WRONG_HOST_OUT" && echo 0 || echo 1) "get: editing metadata cannot rebind the encrypted session"


rm -f "$GET_OUT" "$WRONG_HOST_OUT"

rm -f "$SET_OUT" "$DELETE_OUT"
echo
echo "session tests: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
 && echo 0 || echo 1) "show: metadata marks encrypted payload version"
LIST_OUT="$(HUNT_TEST_ROOT="$TEST_ROOT" bash -c 'HUNT_ROOT="$HUNT_TEST_ROOT"; source "$HUNT_TEST_ROOT/core/common.sh"; source "$HUNT_TEST_ROOT/core/logging.sh"; source "$HUNT_TEST_ROOT/core/session.sh"; session_list')"
check $(printf '%s' "$LIST_OUT" | grep -qx "$LABEL" && echo 0 || echo 1) "list: shows the stored label"

# Decrypt with the expected host and verify that changing editable metadata
# cannot change the host stored inside the encrypted payload.
GET_OUT="$(mktemp)"
WRONG_HOST_OUT="$(mktemp)"
expect -c '
  set timeout 15
  spawn bash "$env(HUNT_TEST_ROOT)/core/session.sh" get "$env(HUNT_TEST_LABEL)" example.test
  expect -re "(?i).*passphrase.*:"
  send "$env(HUNT_TEST_PASSPHRASE)\r"
  expect -exact "Cookie: sessionid=$env(HUNT_TEST_SECRET)"
  expect eof
' >"$GET_OUT" 2>&1
check $(grep -q "$SECRET_VALUE" "$GET_OUT" && echo 0 || echo 1) "get: encrypted payload decrypts for its bound host"

sed -i 's/^host=.*/host=other.test/' "$METAFILE"
expect -c '
  set timeout 15
  spawn bash "$env(HUNT_TEST_ROOT)/core/session.sh" get "$env(HUNT_TEST_LABEL)" other.test
  expect -re "(?i).*passphrase.*:"
  send "$env(HUNT_TEST_PASSPHRASE)\r"
  expect eof
' >"$WRONG_HOST_OUT" 2>&1 || true
check $(grep -qi "host binding" "$WRONG_HOST_OUT" && echo 0 || echo 1) "get: editing metadata cannot rebind the encrypted session"


rm -f "$GET_OUT" "$WRONG_HOST_OUT"

rm -f "$SET_OUT" "$DELETE_OUT"
echo
echo "session tests: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
