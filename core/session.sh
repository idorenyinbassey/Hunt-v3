#!/usr/bin/env bash
# core/session.sh — encrypted session/token storage using `age` (passphrase
# mode, authenticated encryption), replacing the original toolkit's
# plaintext loot/auth/*.txt files and the flawed OpenSSL flow from the
# earlier Stage 2 package. Secrets are never accepted as CLI arguments,
# never logged, and never placed in a command line that could land in
# shell history.

: "${HUNT_SESSION_LABEL_RE:=^[A-Za-z0-9._-]+$}"

_hunt_session_paths() {
  local label="$1" dir
  for dir in "$HUNT_ROOT/private" "$HUNT_ROOT/private/sessions" \
    "$HUNT_ROOT/private/sessions/data" "$HUNT_ROOT/private/sessions/metadata"; do
    [ ! -L "$dir" ] || hunt_fatal "Unsafe symlink in private session storage path: $dir"
  done
  SESSION_DATA="$HUNT_ROOT/private/sessions/data/$label.age"
  SESSION_META="$HUNT_ROOT/private/sessions/metadata/$label.meta"
}

_hunt_session_validate_label() {
  local label="$1"
  [ -n "$label" ] || hunt_fatal "Session label must not be empty"
  [[ "$label" =~ $HUNT_SESSION_LABEL_RE ]] || hunt_fatal "Session label may only contain letters, digits, '.', '_', '-'"
}

# session_set <label>
# Prompts for the secret with hidden input, then hands it to `age -p`,
# which itself prompts for (and confirms) an encryption passphrase via
# the controlling terminal. The plaintext only ever exists in a shell
# variable and in age's own memory during encryption; it is unset
# immediately after.
session_set() {
  local label="$1" host="${2:-}" secret
  _hunt_session_validate_label "$label"
  echo "Enter the secret to store for session '$label'."
  echo "Input is hidden and is never passed as a command-line argument."
  read -r -s -p "Secret: " secret
  echo
  [ -n "$secret" ] || hunt_fatal "Refusing to store an empty secret."
  printf '%s\n' "$secret" | session_set_from_stdin "$label" "$host"
  unset secret
}

# session_set_from_stdin <label> [host]
# The encrypted payload includes the label and host binding. Metadata is
# only a display/index aid; it is not trusted to authorize cookie reuse.
session_set_from_stdin() {
  local label="$1" host="${2:-}" secret tmp meta_tmp
  _hunt_session_validate_label "$label"
  if [ -n "$host" ]; then
    host="$(_hunt_session_normalize_host "$host")" || hunt_fatal "Invalid session host binding."
  fi
  _hunt_session_paths "$label"
  [ ! -L "$SESSION_DATA" ] && [ ! -L "$SESSION_META" ] || hunt_fatal "Refusing symlinked session files."
  hunt_require_cmd age
  mkdir -p "$(dirname -- "$SESSION_DATA")" "$(dirname -- "$SESSION_META")"
  chmod 700 "$HUNT_ROOT/private" "$HUNT_ROOT/private/sessions" \
    "$HUNT_ROOT/private/sessions/data" "$HUNT_ROOT/private/sessions/metadata"
  umask 077
  IFS= read -r secret || true
  [ -n "$secret" ] || hunt_fatal "Refusing to store an empty secret."

  tmp="$(mktemp "${SESSION_DATA}.tmp.XXXXXX")"
  meta_tmp="$(mktemp "${SESSION_META}.tmp.XXXXXX")"
  chmod 600 "$tmp" "$meta_tmp"
  set -o pipefail
  if ! printf '%s' "$secret" | python3 -c '
import json, sys
label, host = sys.argv[1:3]
cookie = sys.stdin.read()
json.dump({"version": 1, "label": label, "host": host, "cookie": cookie},
          sys.stdout, separators=(",", ":"))
' "$label" "$host" | age -p -o "$tmp"; then
    rm -f "$tmp" "$meta_tmp"
    unset secret
    hunt_fatal "Could not encrypt the host-bound session payload."
  fi
  unset secret
  chmod 600 "$tmp"
  mv -f -- "$tmp" "$SESSION_DATA" || {
    rm -f "$tmp" "$meta_tmp"
    hunt_fatal "Could not atomically replace the encrypted session."
  }
  {
    printf 'label=%s\n' "$label"
    printf 'host=%s\n' "$host"
    printf 'payload_version=1\n'
    printf 'updated_at=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  } > "$meta_tmp"
  chmod 600 "$meta_tmp"
  mv -f -- "$meta_tmp" "$SESSION_META" || {
    rm -f "$meta_tmp"
    hunt_fatal "Encrypted session saved, but metadata update failed. Re-run login to reconcile it."
  }
  chmod 600 "$SESSION_DATA" "$SESSION_META"
  hunt_log "session stored: $label"
  hunt_info "Encrypted session saved for '$label' with its host binding inside the ciphertext."
}


# session_set_from_jar <label> <host>
# Encrypt the complete Netscape cookie jar so scanners can enforce scope/expiry.
session_set_from_jar() {
  local label="$1" host="$2" tmp meta_tmp
  _hunt_session_validate_label "$label"
  host="$(_hunt_session_normalize_host "$host")" || hunt_fatal "Invalid session host binding."
  _hunt_session_paths "$label"
  [ ! -L "$SESSION_DATA" ] && [ ! -L "$SESSION_META" ] || hunt_fatal "Refusing symlinked session files."
  hunt_require_cmd age
  mkdir -p "$(dirname -- "$SESSION_DATA")" "$(dirname -- "$SESSION_META")"
  chmod 700 "$HUNT_ROOT/private" "$HUNT_ROOT/private/sessions" "$HUNT_ROOT/private/sessions/data" "$HUNT_ROOT/private/sessions/metadata"
  umask 077
  tmp="$(mktemp "${SESSION_DATA}.tmp.XXXXXX")"
  meta_tmp="$(mktemp "${SESSION_META}.tmp.XXXXXX")"
  chmod 600 "$tmp" "$meta_tmp"
  set -o pipefail
  if ! python3 "$HUNT_ROOT/core/session_cookie_payload.py" "$label" "$host" | age -p -o "$tmp"; then
    rm -f "$tmp" "$meta_tmp"
    hunt_fatal "Could not encrypt the scoped cookie-jar session."
  fi
  chmod 600 "$tmp"
  mv -f -- "$tmp" "$SESSION_DATA" || { rm -f "$tmp" "$meta_tmp"; hunt_fatal "Could not atomically replace the encrypted session."; }
  {
    printf 'label=%s\n' "$label"
    printf 'host=%s\n' "$host"
    printf 'payload_version=2\n'
    printf 'updated_at=%s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  } > "$meta_tmp"
  chmod 600 "$meta_tmp"
  mv -f -- "$meta_tmp" "$SESSION_META" || { rm -f "$meta_tmp"; hunt_fatal "Encrypted session saved, but metadata update failed. Re-run login to reconcile it."; }
  chmod 600 "$SESSION_DATA" "$SESSION_META"
  hunt_log "scoped session stored: $label"
  hunt_info "Encrypted session saved with cookie scope and expiry metadata."
}

_hunt_session_normalize_host() {
  python3 - "$1" <<'PYEOF'
import ipaddress, re, sys
raw = sys.argv[1].strip().lower()
if not raw or any(ch in raw for ch in "/\\?#@") or ":" in raw:
    raise SystemExit(1)
if raw.endswith("."):
    raw = raw[:-1]
if not raw or raw.endswith("."):
    raise SystemExit(1)
try:
    print(ipaddress.ip_address(raw).compressed.lower())
    raise SystemExit(0)
except ValueError:
    pass
try:
    host = raw.encode("idna").decode("ascii").lower()
except UnicodeError:
    raise SystemExit(1)
label = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
if len(host) > 253 or not all(re.fullmatch(label, part) for part in host.split(".")):
    raise SystemExit(1)
print(host)
PYEOF
}

# session_get <label> [expected-host]
# Decrypt, validate the label and encrypted host binding, then return only
# the cookie value. Legacy sessions remain readable only without an expected
# host; authenticated modules must supply the host they are about to touch.
session_get() {
  local label="$1" expected_host="${2:-}"
  _hunt_session_validate_label "$label"
  _hunt_session_paths "$label"
  [ -f "$SESSION_DATA" ] && [ ! -L "$SESSION_DATA" ] && [ -s "$SESSION_DATA" ] || hunt_fatal "No safe stored session for '$label'"
  hunt_require_cmd age
  if [ -n "$expected_host" ]; then
    expected_host="$(_hunt_session_normalize_host "$expected_host")" || hunt_fatal "Invalid expected session host."
  fi
  set -o pipefail
  if ! age -d "$SESSION_DATA" | python3 -c '
import json, sys
expected_label, expected_host = sys.argv[1:]
raw = sys.stdin.read()
try:
    payload = json.loads(raw)
except json.JSONDecodeError:
    if expected_host:
        raise SystemExit("Legacy session has no encrypted host binding; log in again.")
    sys.stdout.write(raw)
    raise SystemExit(0)
if not isinstance(payload, dict) or payload.get("version") not in (1, 2):
    if expected_host:
        raise SystemExit("Legacy session has no encrypted host binding; log in again.")
    sys.stdout.write(raw)
    raise SystemExit(0)
if payload.get("label") != expected_label:
    raise SystemExit("Encrypted session label binding does not match.")
host = payload.get("host")
if not isinstance(host, str):
    raise SystemExit("Encrypted session host binding is invalid.")
if expected_host and host != expected_host:
    raise SystemExit("Encrypted session host binding does not match the requested target.")
if payload.get("version") == 1 and expected_host:
    raise SystemExit("Legacy session lacks cookie-scope metadata; log in again before authenticated testing.")
if payload.get("version") == 2:
    import time
    items = payload.get("cookies")
    if not isinstance(items, list):
        raise SystemExit("Encrypted cookie metadata is invalid.")
    valid = [c for c in items if isinstance(c, dict) and
             (not c.get("expires") or int(c["expires"]) > int(time.time()))]
    if not valid:
        raise SystemExit("All saved session cookies have expired; log in again.")
    if expected_host:
        for item in valid:
            domain = str(item.get("domain", "")).lstrip(".").lower()
            path = item.get("path")
            subdomains = item.get("include_subdomains") is True
            if path != "/":
                raise SystemExit("Saved session contains a Path-restricted cookie; current HUNT modules cannot preserve its Path scope.")
            if expected_host != domain and not (subdomains and expected_host.endswith("." + domain)):
                raise SystemExit("Saved cookie domain does not match the exact requested host.")
    cookie = "Cookie: " + "; ".join(str(c["name"]) + "=" + str(c["value"]) for c in valid)
else:
    cookie = payload.get("cookie")
if not isinstance(cookie, str) or not cookie:
    raise SystemExit("Encrypted session cookie payload is empty or invalid.")
sys.stdout.write(cookie)
' "$label" "$expected_host"; then
    hunt_err "Saved session integrity/host binding check failed."
    return 1
  fi
}



# session_get_nikto <label> <expected-host>
# Return host-bound cookie attributes for the strict Nikto policy gate.
session_get_nikto() {
  local label="$1" expected_host="$2"
  _hunt_session_validate_label "$label"
  _hunt_session_paths "$label"
  [ -f "$SESSION_DATA" ] && [ ! -L "$SESSION_DATA" ] && [ -s "$SESSION_DATA" ] || hunt_fatal "No safe stored session for '$label'"
  expected_host="$(_hunt_session_normalize_host "$expected_host")" || hunt_fatal "Invalid expected session host."
  hunt_require_cmd age
  set -o pipefail
  if ! age -d "$SESSION_DATA" | python3 -c '
import json, sys, time
label, host = sys.argv[1:3]
try:
    payload = json.load(sys.stdin)
except Exception:
    raise SystemExit("Legacy session has no cookie-scope metadata; log in again.")
if not isinstance(payload, dict) or payload.get("version") != 2:
    raise SystemExit("Saved session predates cookie-scope protection; log in again.")
if payload.get("label") != label or payload.get("host") != host:
    raise SystemExit("Encrypted session label/host binding does not match.")
cookies = payload.get("cookies")
if not isinstance(cookies, list) or not cookies:
    raise SystemExit("Encrypted cookie metadata is empty or invalid.")
now = int(time.time())
valid = [c for c in cookies if isinstance(c, dict) and
         (not c.get("expires") or int(c["expires"]) > now)]
if not valid:
    raise SystemExit("All saved session cookies have expired; log in again.")
json.dump({"version": 2, "label": label, "host": host, "cookies": valid},
          sys.stdout, separators=(",", ":"))
' "$label" "$expected_host"; then
    hunt_err "Saved session cannot be used safely by Nikto; refresh the login session."
    return 1
  fi
}

# session_list -- labels only, never secrets.
session_list() {
  local dir="$HUNT_ROOT/private/sessions/data"
  local f label found=0
  shopt -s nullglob
  for f in "$dir"/*.age; do
    label="$(basename -- "$f" .age)"
    echo "$label"
    found=1
  done
  shopt -u nullglob
  [ "$found" -eq 1 ] || echo "(no stored sessions)"
}

# session_show <label> -- metadata only, never the secret.
session_show() {
  local label="$1"
  _hunt_session_validate_label "$label"
  _hunt_session_paths "$label"
  [ -f "$SESSION_META" ] || hunt_fatal "No session metadata for '$label'"
  cat "$SESSION_META"
}

# session_delete <label>
session_delete() {
  local label="$1"
  _hunt_session_validate_label "$label"
  _hunt_session_paths "$label"
  if [ ! -f "$SESSION_DATA" ] && [ ! -f "$SESSION_META" ]; then
    hunt_fatal "No stored session for '$label'"
  fi
  hunt_confirm "Delete stored session '$label'? This cannot be undone here" \
    || { echo "Aborted."; return 1; }
  rm -f "$SESSION_DATA" "$SESSION_META"
  hunt_log "session deleted: $label"
  hunt_warn "Reminder: deleting a file does not guarantee every physical copy on flash storage is erased, and a decrypted secret may still be cached in memory or scrollback."
}

# Allow this file to be run directly as a small CLI, not just sourced.
if [ "${BASH_SOURCE[0]}" = "${0}" ]; then
  set -Eeuo pipefail
  ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
  HUNT_ROOT="$ROOT"
  source "$ROOT/core/common.sh"
  source "$ROOT/core/logging.sh"
  cmd="${1:-}"; label="${2:-}"
  case "$cmd" in
    set)        session_set "$label" "${3:-}" ;;
    set-stdin)  session_set_from_stdin "$label" "${3:-}" ;;  # internal use by modules/auth.sh
    set-jar)    session_set_from_jar "$label" "${3:-}" ;;  # internal use by modules/auth.sh
    list)   session_list ;;
    show)   session_show "$label" ;;
    get)    session_get "$label" "${3:-}" ;;
    get-nikto) session_get_nikto "$label" "${3:-}" ;;
    delete) session_delete "$label" ;;
    *) echo "Usage: session.sh <set|set-stdin|set-jar|list|show|get|get-nikto|delete> [label] [host]"; exit 1 ;;
  esac
fi
