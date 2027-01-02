#!/usr/bin/env bash
# modules/auth.sh — V2 wrapper around the original auth.sh. The login flow
# itself (fetch page, extract CSRF, POST credentials, verify) is unchanged.
# What changes: the resulting Cookie header goes into the age-encrypted
# session store (core/session.sh), not a plaintext loot/auth/*.txt file,
# and the target host is checked against scope before any request is sent.
# Usage: bash modules/auth.sh <target-name> <login|test|show|clear>
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
HUNT_ROOT="$ROOT"
source "$ROOT/core/common.sh"
source "$ROOT/core/scope.sh"
source "$ROOT/core/safety.sh"
source "$ROOT/core/logging.sh"
source "$ROOT/core/runner.sh"

hunt_stop_check

T="${1:-}"; ACTION="${2:-login}"
[ -z "$T" ] && { echo "Usage: auth.sh <target-name> <login|test|show|clear>"; exit 1; }
hunt_validate_label "$T"

D="$ROOT/targets/$T/loot/auth"
mkdir -p "$D"
CONF="$D/config.env"   # non-secret: URLs and field names only; values are encoded, never sourced.

auth_defaults() {
  : "${LOGIN_PAGE:=}"
  : "${LOGIN_POST:=}"
  : "${USER_FIELD:=username}"
  : "${PASS_FIELD:=password}"
  : "${CSRF_FIELD:=}"
  : "${EXTRA_FIELDS:=}"
  : "${TEST_URL:=}"
  : "${SUCCESS_STRING:=}"
}

load_auth_config() {
  [ -f "$CONF" ] || return 0
  local marker line key encoded value
  IFS= read -r marker < "$CONF" || marker=""
  if [ "$marker" != "# HUNT_AUTH_CONFIG_V2" ]; then
    hunt_warn "Legacy auth config was not loaded because old files were shell code. Re-enter the non-secret login settings once."
    return 0
  fi
  while IFS= read -r line; do
    key="${line%%=*}"; encoded="${line#*=}"
    case "$key" in
      LOGIN_PAGE|LOGIN_POST|USER_FIELD|PASS_FIELD|CSRF_FIELD|EXTRA_FIELDS|TEST_URL|SUCCESS_STRING) ;;
      *) continue ;;
    esac
    value="$(printf '%s' "$encoded" | base64 -d 2>/dev/null)" || {
      hunt_warn "Saved auth config is invalid; re-enter the login settings."
      return 1
    }
    printf -v "$key" '%s' "$value"
  done < <(tail -n +2 "$CONF")
}

save_auth_config() {
  local key value tmp
  umask 077
  tmp="$(mktemp "${CONF}.XXXXXX")"
  {
    printf '# HUNT_AUTH_CONFIG_V2\n'
    for key in LOGIN_PAGE LOGIN_POST USER_FIELD PASS_FIELD CSRF_FIELD EXTRA_FIELDS TEST_URL SUCCESS_STRING; do
      value="${!key}"
      printf '%s=%s\n' "$key" "$(printf '%s' "$value" | base64 | tr -d '\n')"
    done
  } > "$tmp"
  chmod 600 "$tmp"
  mv -f "$tmp" "$CONF"
}

auth_url_host() {
  hunt_url_auth_host "$1"
}

case "$ACTION" in
  clear)
    bash "$ROOT/core/session.sh" delete "$T" || true
    rm -f "$CONF"
    echo "Cleared stored session and config for $T"
    exit 0 ;;
  show)
    if bash "$ROOT/core/session.sh" show "$T" 2>/dev/null; then
      :
    else
      echo "No session yet. Run: bash modules/auth.sh $T login"
    fi
    exit 0 ;;
  test)
    auth_defaults
    load_auth_config
    [ -n "${TEST_URL:-}" ] || { echo "No TEST_URL saved; run login first."; exit 1; }
    TEST_HOST="$(auth_url_host "$TEST_URL")" || hunt_fatal "Invalid verification URL: use an HTTPS URL on the standard port without user-info."
    hunt_scope_require "$TEST_HOST"
    SESSION_META="$ROOT/private/sessions/metadata/$T.meta"
    SESSION_HOST="$(awk -F= '$1=="host" {print $2; exit}' "$SESSION_META" 2>/dev/null || true)"
    [ -n "$SESSION_HOST" ] && [ "$TEST_HOST" = "$SESSION_HOST" ] || hunt_fatal "Verification URL must match the host bound to this saved session."
    umask 077
    TEST_TMP="$(mktemp -d)"
    chmod 700 "$TEST_TMP"
    trap 'rm -rf "$TEST_TMP"' EXIT
    COOKIE_LINE="$(bash "$ROOT/core/session.sh" get "$T" "$TEST_HOST")" || hunt_fatal "Failed to decrypt session for '$T'"
    printf '%s\n' "$COOKIE_LINE" > "$TEST_TMP/cookie.header"
    chmod 600 "$TEST_TMP/cookie.header"
    unset COOKIE_LINE
    hunt_stop_check
    TEST_HOST="$(auth_url_host "$TEST_URL")" || hunt_fatal "Invalid verification URL."
    hunt_scope_require "$TEST_HOST"
    CODE=$(curl -sS -o "$TEST_TMP/auth_test.html" -w "%{http_code}" -H "@$TEST_TMP/cookie.header" "$TEST_URL")
    echo "Status: $CODE"
    if [ -n "${SUCCESS_STRING:-}" ]; then
      grep -q "$SUCCESS_STRING" "$TEST_TMP/auth_test.html" \
        && echo "Session looks valid (success string found)" \
        || echo "Session may be expired -- rerun: bash modules/auth.sh $T login"
    fi
    exit 0 ;;
  login) ;;
  *) echo "Unknown action: $ACTION"; exit 1 ;;
esac

echo "=============================================="
echo " Session/cookie-aware login — target: $T"
echo "=============================================="
echo "This sends a real login request to the target. Confirm:"
echo "  1. This host and login flow are in written scope"
echo "  2. You're using a test/authorized account, not a real user's credentials"
hunt_confirm "Confirm both of the above" || { echo "Aborted."; exit 1; }

RUN_ID="$(hunt_run_id)"
RUN_DIR="$(runner_run_dir "$T" "$RUN_ID")"
STAGE_DIR="$(runner_stage_dir "$RUN_DIR" auth)"
hunt_log_init "$STAGE_DIR/module.log"
runner_mark_start "$STAGE_DIR"

# Serialize the entire login/config/session transaction per target so two
# concurrent logins cannot pair one config with another session.
AUTH_LOCK_DIR="$ROOT/private/auth-locks"
mkdir -p "$AUTH_LOCK_DIR"
chmod 700 "$ROOT/private" "$AUTH_LOCK_DIR"
AUTH_LOCK="$AUTH_LOCK_DIR/$T.lock"
if ! mkdir "$AUTH_LOCK" 2>/dev/null; then
  hunt_fatal "Another login for '$T' is already running. Wait for it to finish before retrying."
fi
TMPDIR_JAR=""
JAR=""
trap 'code=$?; if [ -n "$JAR" ] && [ -f "$JAR" ]; then shred -u "$JAR" 2>/dev/null || rm -f "$JAR"; fi; [ -z "$TMPDIR_JAR" ] || rm -rf "$TMPDIR_JAR"; rmdir "$AUTH_LOCK" 2>/dev/null || true; runner_mark_done "$STAGE_DIR" "$code"' EXIT

# Reuse only validated, non-executable config values.
auth_defaults
load_auth_config

read -r -p "Login page URL (GET) [${LOGIN_PAGE:-none}]: " IN
LOGIN_PAGE="${IN:-$LOGIN_PAGE}"
read -r -p "Login POST URL [${LOGIN_POST:-$LOGIN_PAGE}]: " IN
LOGIN_POST="${IN:-${LOGIN_POST:-$LOGIN_PAGE}}"

LOGIN_HOST="$(auth_url_host "$LOGIN_PAGE")" || hunt_fatal "Invalid login page URL: use an HTTPS URL on the standard port without user-info."
POST_HOST="$(auth_url_host "$LOGIN_POST")" || hunt_fatal "Invalid login POST URL: use an HTTPS URL on the standard port without user-info."
# Independent scope check, before a single byte is sent anywhere.
hunt_scope_require "$LOGIN_HOST"
hunt_scope_require "$POST_HOST"
[ "$LOGIN_HOST" = "$POST_HOST" ] || hunt_fatal "Login page and POST URL must use the same host so the saved session can be host-bound safely."

read -r -p "Username field name [${USER_FIELD:-username}]: " IN
USER_FIELD="${IN:-${USER_FIELD:-username}}"
read -r -p "Password field name [${PASS_FIELD:-password}]: " IN
PASS_FIELD="${IN:-${PASS_FIELD:-password}}"
read -r -p "Username: " USERNAME
read -r -s -p "Password: " PASSWORD; echo
read -r -p "CSRF token field name (blank if none) [${CSRF_FIELD:-}]: " IN
CSRF_FIELD="${IN:-$CSRF_FIELD}"
read -r -p "Extra static form fields (name=value, comma-separated, blank if none) [${EXTRA_FIELDS:-}]: " IN
EXTRA_FIELDS="${IN:-$EXTRA_FIELDS}"
read -r -p "A URL to verify login against (e.g. /dashboard) [${TEST_URL:-}]: " IN
TEST_URL="${IN:-$TEST_URL}"
read -r -p "A string only present when logged in (e.g. 'Logout') [${SUCCESS_STRING:-}]: " IN
SUCCESS_STRING="${IN:-$SUCCESS_STRING}"

hunt_stop_check
# Ephemeral cookie jar lives only for the duration of this login flow.
umask 077
TMPDIR_JAR="$(mktemp -d)"
chmod 700 "$TMPDIR_JAR"
JAR="$TMPDIR_JAR/cookies.txt"

hunt_info "Fetching login page"
hunt_stop_check
LOGIN_HOST="$(auth_url_host "$LOGIN_PAGE")" || hunt_fatal "Invalid login page URL."
hunt_scope_require "$LOGIN_HOST"
curl -s -c "$JAR" -b "$JAR" -A "Mozilla/5.0" "$LOGIN_PAGE" -o "$TMPDIR_JAR/login_page.html"

CSRF_VALUE=""
if [ -n "$CSRF_FIELD" ]; then
  hunt_info "Extracting CSRF token ($CSRF_FIELD)"
  CSRF_VALUE=$(python3 - "$TMPDIR_JAR/login_page.html" "$CSRF_FIELD" << 'PYEOF'
import re, sys
html = open(sys.argv[1], encoding="utf-8", errors="ignore").read()
field = re.escape(sys.argv[2])
m = re.search(rf'name=["\']{field}["\'][^>]*value=["\']([^"\']+)["\']', html)
if not m:
    m = re.search(rf'value=["\']([^"\']+)["\'][^>]*name=["\']{field}["\']', html)
print(m.group(1) if m else "")
PYEOF
)
  if [ -z "$CSRF_VALUE" ]; then
    hunt_warn "Token not found automatically. Check $TMPDIR_JAR/login_page.html by hand (this directory is deleted when the script exits)."
  else
    echo "Found CSRF token."
  fi
fi

hunt_info "Submitting login"
# Reject curl's @file delimiter in field names, then stream secret values
# through inherited file descriptors instead of writing them to disk.
for field in "$USER_FIELD" "$PASS_FIELD" "$CSRF_FIELD"; do
  case "$field" in
    *"@"*) hunt_fatal "Form field names must not contain @." ;;
  esac
done

EXTRA_POST_ARGS=()
if [ -n "$EXTRA_FIELDS" ]; then
  IFS=',' read -r -a EXTRA_FIELD_PAIRS <<< "$EXTRA_FIELDS"
  for pair in "${EXTRA_FIELD_PAIRS[@]}"; do
    case "$pair" in
      *=*) ;;
      *) hunt_fatal "Extra static form fields must use name=value, comma-separated." ;;
    esac
    field="${pair%%=*}"
    value="${pair#*=}"
    [ -n "$field" ] || hunt_fatal "Extra static form field names must not be empty."
    case "$field" in
      *"@"*) hunt_fatal "Form field names must not contain @." ;;
    esac
    EXTRA_POST_ARGS+=(--data-urlencode "$field=$value")
  done
fi

exec {USER_FD}< <(printf '%s' "$USERNAME")
exec {PASS_FD}< <(printf '%s' "$PASSWORD")
POST_ARGS=(--data-urlencode "$USER_FIELD@/dev/fd/$USER_FD"
           --data-urlencode "$PASS_FIELD@/dev/fd/$PASS_FD")
if [ -n "$CSRF_FIELD" ] && [ -n "$CSRF_VALUE" ]; then
  exec {CSRF_FD}< <(printf '%s' "$CSRF_VALUE")
  POST_ARGS+=(--data-urlencode "$CSRF_FIELD@/dev/fd/$CSRF_FD")
fi
POST_ARGS+=("${EXTRA_POST_ARGS[@]}")

hunt_stop_check
POST_HOST="$(auth_url_host "$LOGIN_POST")" || hunt_fatal "Invalid login POST URL."
hunt_scope_require "$POST_HOST"
HTTP_CODE=$(curl -sS -o "$TMPDIR_JAR/login_response.html" -w "%{http_code}" \
  -c "$JAR" -b "$JAR" -A "Mozilla/5.0" -e "$LOGIN_PAGE" \
  "${POST_ARGS[@]}" "$LOGIN_POST")
exec {USER_FD}<&-
exec {PASS_FD}<&-
[ -z "${CSRF_FD:-}" ] || exec {CSRF_FD}<&-
unset USERNAME PASSWORD CSRF_VALUE POST_ARGS
echo "Login response status: $HTTP_CODE"

# Save only non-secret settings in a non-executable, base64-value format.
save_auth_config

if [ -n "$TEST_URL" ] && [ -n "$SUCCESS_STRING" ]; then
  TEST_HOST="$(auth_url_host "$TEST_URL")" || hunt_fatal "Invalid verification URL."
  hunt_scope_require "$TEST_HOST"
  [ "$TEST_HOST" = "$LOGIN_HOST" ] || hunt_fatal "Verification URL must use the same host as the login session."
  hunt_info "Verifying session"
  curl -s -b "$JAR" "$TEST_URL" -o "$TMPDIR_JAR/test_page.html"
  grep -q "$SUCCESS_STRING" "$TMPDIR_JAR/test_page.html" \
    && echo "Login verified: success string found." \
    || hunt_warn "Login NOT verified -- check field names, CSRF handling, or cookie jar."
fi

hunt_info "Encrypting session for storage (you'll be asked for an encryption passphrase)"
bash "$ROOT/core/session.sh" set-jar "$T" "$LOGIN_HOST" < "$JAR"
# trap above wipes the plaintext jar/html files on exit.

hunt_info "Session saved (encrypted)."
echo "Use it with:"
echo "  bash modules/recon.sh <domain> $T --auth"
echo "  bash modules/scan.sh $T --auth"
echo "  bash modules/sqlmap.sh $T --auth"
echo "  bash modules/auth.sh $T test      # re-verify it's still valid"
echo "  bash core/session.sh get $T       # decrypt and view it directly"
