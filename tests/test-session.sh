#!/usr/bin/env bash
# Offline encrypted cookie-session test. Uses an isolated private store.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
TEST_ROOT="$(mktemp -d)"
LABEL="session-test-$$_${RANDOM}"
SECRET_VALUE="dummy-session-cookie-for-tests"
PASSPHRASE="test-only-passphrase-not-a-real-secret"
COOKIE_JAR="$TEST_ROOT/cookies.txt"
mkdir -p "$TEST_ROOT/core" "$TEST_ROOT/private/sessions/data" "$TEST_ROOT/private/sessions/metadata"
cp -R "$ROOT/core/." "$TEST_ROOT/core/"
chmod 700 "$TEST_ROOT/private" "$TEST_ROOT/private/sessions" "$TEST_ROOT/private/sessions/data" "$TEST_ROOT/private/sessions/metadata"
printf 'example.test\tFALSE\t/\tTRUE\t0\tsessionid\t%s\n' "$SECRET_VALUE" > "$COOKIE_JAR"
chmod 600 "$COOKIE_JAR"
DATAFILE="$TEST_ROOT/private/sessions/data/$LABEL.age"
METAFILE="$TEST_ROOT/private/sessions/metadata/$LABEL.meta"
SET_OUT="$TEST_ROOT/set.out"
GET_OUT="$TEST_ROOT/get.out"
WRONG_OUT="$TEST_ROOT/wrong-host.out"
cleanup() { rm -rf "$TEST_ROOT"; }
trap cleanup EXIT
export HUNT_TEST_ROOT="$TEST_ROOT" HUNT_TEST_LABEL="$LABEL"
export HUNT_TEST_COOKIE_JAR="$COOKIE_JAR" HUNT_TEST_PASSPHRASE="$PASSPHRASE" HUNT_TEST_COOKIE_VALUE="$SECRET_VALUE"

expect -c '
  set timeout 20
  spawn bash -c "bash $env(HUNT_TEST_ROOT)/core/session.sh set-jar $env(HUNT_TEST_LABEL) example.test < $env(HUNT_TEST_COOKIE_JAR)"
  expect -re "(?i).*passphrase.*:"
  send "$env(HUNT_TEST_PASSPHRASE)\\r"
  expect -re "(?i).*confirm passphrase.*:"
  send "$env(HUNT_TEST_PASSPHRASE)\\r"
  expect eof
' >"$SET_OUT" 2>&1
[ -s "$DATAFILE" ] && [ -s "$METAFILE" ] || { cat "$SET_OUT"; echo "FAIL: scoped session was not stored"; exit 1; }
grep -qx 'payload_version=2' "$METAFILE" || { echo "FAIL: metadata does not mark payload version 2"; exit 1; }
[ "$(stat -c '%a' "$DATAFILE")" = "600" ] || { echo "FAIL: encrypted session permissions are not 600"; exit 1; }
if grep -q "$SECRET_VALUE" "$DATAFILE"; then echo "FAIL: plaintext cookie leaked into ciphertext file"; exit 1; fi

expect -c '
  set timeout 20
  spawn bash "$env(HUNT_TEST_ROOT)/core/session.sh" get "$env(HUNT_TEST_LABEL)" example.test
  expect -re "(?i).*passphrase.*:"
  send "$env(HUNT_TEST_PASSPHRASE)\\r"
  expect -re "Cookie: sessionid=$env(HUNT_TEST_COOKIE_VALUE)"
  expect eof
' >"$GET_OUT" 2>&1

grep -q "$SECRET_VALUE" "$GET_OUT" || { cat "$GET_OUT"; echo "FAIL: decrypted session did not return the cookie"; exit 1; }

expect -c '
  set timeout 20
  spawn bash "$env(HUNT_TEST_ROOT)/core/session.sh" get "$env(HUNT_TEST_LABEL)" other.test
  expect -re "(?i).*passphrase.*:"
  send "$env(HUNT_TEST_PASSPHRASE)\\r"
  expect eof
' >"$WRONG_OUT" 2>&1 || true
grep -qi "host binding" "$WRONG_OUT" || { cat "$WRONG_OUT"; echo "FAIL: encrypted host binding was not enforced"; exit 1; }

echo "session tests: 4 passed, 0 failed"
