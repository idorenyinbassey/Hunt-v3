#!/usr/bin/env bash
# Run a bounded, single-host Nikto web-server assessment for the AI agent.
# Usage: modules/nikto.sh <host> <target-label> [--auth]
set -Eeuo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
HUNT_ROOT="$ROOT"
source "$ROOT/core/common.sh"
source "$ROOT/core/scope.sh"
source "$ROOT/core/safety.sh"
source "$ROOT/core/logging.sh"
source "$ROOT/core/runner.sh"

hunt_stop_check
HOST="${1:-}"; T="${2:-}"; AUTHFLAG=0
[ -n "$HOST" ] && [ -n "$T" ] || { echo "Usage: nikto.sh <host> <target-label> [--auth]"; exit 1; }
[ "${3:-}" = "--auth" ] && AUTHFLAG=1
hunt_validate_label "$T"

# Nikto is deliberately restricted to one exact HTTPS hostname on port 443.
NORMALIZED="$(hunt_url_auth_host "https://$HOST")" || hunt_fatal "Nikto requires a valid DNS hostname and HTTPS standard port."
[ "$NORMALIZED" = "${HOST,,}" ] || hunt_fatal "Nikto target hostname must be normalized."
hunt_scope_require "$NORMALIZED"

NIKTO_CONFIG_DEFAULT="$HOME/nikto/program/nikto.conf.default"
[ -s "$NIKTO_CONFIG_DEFAULT" ] || hunt_fatal "Nikto default config not found at $NIKTO_CONFIG_DEFAULT; run setup.sh first."
command -v nikto >/dev/null 2>&1 || hunt_fatal "Nikto is not installed; run setup.sh first."

RUN_ID="$(hunt_run_id)"
RUN_DIR="$(runner_run_dir "$T" "$RUN_ID")"
STAGE_DIR="$(runner_stage_dir "$RUN_DIR" nikto)"
hunt_log_init "$STAGE_DIR/module.log"
runner_mark_start "$STAGE_DIR"
OUT="$STAGE_DIR/output"
mkdir -p "$OUT"

umask 077
mkdir -p "$ROOT/private/ai"
AUTH_TMP="$(mktemp -d "$ROOT/private/ai/nikto.XXXXXX")"
chmod 700 "$AUTH_TMP"
trap 'rm -rf "$AUTH_TMP"' EXIT
CONFIG="$AUTH_TMP/nikto.conf"
cp "$NIKTO_CONFIG_DEFAULT" "$CONFIG"
chmod 600 "$CONFIG"
printf '\nUPDATES=no\nPROMPTS=no\nSSLKEEPALIVE=0\n' >> "$CONFIG"

if [ "$AUTHFLAG" = "1" ]; then
  SESSION_META="$ROOT/private/sessions/metadata/$T.meta"
  SESSION_DATA="$ROOT/private/sessions/data/$T.age"
  [ ! -L "$SESSION_META" ] && [ ! -L "$SESSION_DATA" ] && [ -s "$SESSION_META" ] && [ -s "$SESSION_DATA" ] || hunt_fatal "Authenticated Nikto requires a complete saved session."
  SESSION_HOST="$(awk -F= '$1=="host" {print $2; exit}' "$SESSION_META")"
  [ "$SESSION_HOST" = "$NORMALIZED" ] || hunt_fatal "Saved session is not bound to the exact Nikto target host."
  COOKIE_LINE="$(bash "$ROOT/core/session.sh" get "$T" "$NORMALIZED")" || hunt_fatal "Could not decrypt the host-bound session."
  printf '%s\n' "$COOKIE_LINE" > "$AUTH_TMP/cookie.header"
  chmod 600 "$AUTH_TMP/cookie.header"
  unset COOKIE_LINE
  python3 - "$AUTH_TMP/cookie.header" "$CONFIG" <<'PYEOF'
import http.cookies, pathlib, re, sys
cookie_path, config_path = map(pathlib.Path, sys.argv[1:])
header = cookie_path.read_text(encoding="utf-8").strip()
if header.lower().startswith("cookie:"):
    header = header.split(":", 1)[1].strip()
if not header or any(ord(c) < 0x20 or ord(c) == 0x7f for c in header):
    raise SystemExit("Stored cookie header is invalid.")
jar = http.cookies.SimpleCookie()
try:
    jar.load(header)
except Exception:
    raise SystemExit("Stored cookie header could not be parsed.")
if not jar:
    raise SystemExit("Stored cookie header contains no usable cookies.")
parts = []
name_re = re.compile(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+")
value_re = re.compile(r"[\x21\x23-\x2B\x2D-\x3A\x3C-\x5B\x5D-\x7E]*")
for name, morsel in jar.items():
    value = morsel.value
    if not name_re.fullmatch(name) or not value_re.fullmatch(value):
        raise SystemExit("Stored cookie contains characters unsafe for Nikto config.")
    parts.append(f'"{name}={value}"')
config = config_path.read_text(encoding="utf-8")
config += "\nSTATIC-COOKIE=" + ";".join(parts) + "\n"
config_path.write_text(config, encoding="utf-8")
PYEOF
  AUTH_CONFIG="$ROOT/targets/$T/loot/auth/config.env"
  [ -f "$AUTH_CONFIG" ] && [ ! -L "$AUTH_CONFIG" ] || hunt_fatal "Authenticated Nikto requires saved login verification settings; configure them with modules/auth.sh $T login."
  python3 - "$AUTH_CONFIG" "$AUTH_TMP/test-url" "$AUTH_TMP/success-marker" <<'PYEOF'
import base64, pathlib, sys
config, url_path, marker_path = map(pathlib.Path, sys.argv[1:])
lines = config.read_text(encoding="utf-8").splitlines()
if not lines or lines[0] != "# HUNT_AUTH_CONFIG_V2":
    raise SystemExit("Saved authentication settings are missing or unsupported.")
values = {}
for line in lines[1:]:
    key, sep, encoded = line.partition("=")
    if sep and key in {"TEST_URL", "SUCCESS_STRING"}:
        try:
            values[key] = base64.b64decode(encoded, validate=True).decode("utf-8")
        except Exception:
            raise SystemExit("Saved authentication verification settings are invalid.")
url, marker = values.get("TEST_URL", ""), values.get("SUCCESS_STRING", "")
if not url or not marker or any(ord(c) < 0x20 or ord(c) == 0x7f for c in url + marker):
    raise SystemExit("Authenticated Nikto requires saved TEST_URL and SUCCESS_STRING settings. Configure them with modules/auth.sh.")
url_path.write_text(url, encoding="utf-8")
marker_path.write_text(marker, encoding="utf-8")
PYEOF
  chmod 600 "$AUTH_TMP/test-url" "$AUTH_TMP/success-marker"
  TEST_URL="$(cat "$AUTH_TMP/test-url")"
  SUCCESS_STRING="$(cat "$AUTH_TMP/success-marker")"
  TEST_HOST="$(hunt_url_auth_host "$TEST_URL")" || hunt_fatal "Saved authentication verification URL must be HTTPS on the standard port."
  [ "$TEST_HOST" = "$NORMALIZED" ] || hunt_fatal "Saved authentication verification URL is not on the exact Nikto target host."
  hunt_scope_require "$TEST_HOST"
fi

hunt_active_gate "Nikto web checks against https://$NORMALIZED (single host, bounded 5-minute run)" || exit 1
hunt_stop_check

if [ "$AUTHFLAG" -eq 1 ]; then
  echo "Verifying saved authentication before Nikto..."
  CURRENT_URL="$TEST_URL"
  AUTH_OK=0
  for attempt in 1 2 3 4 5 6; do
    hunt_stop_check
    HTTP_CODE="$(curl -sS --connect-timeout 10 --max-time 20 \
      -D "$AUTH_TMP/response.headers" -o "$AUTH_TMP/response.body" \
      -w '%{http_code}' -H "@$AUTH_TMP/cookie.header" "$CURRENT_URL")" \
      || hunt_fatal "Authentication preflight could not complete its HTTPS request."
    case "$HTTP_CODE" in
      2??)
        if grep -Fq -- "$SUCCESS_STRING" "$AUTH_TMP/response.body"; then
          AUTH_OK=1
          break
        fi
        hunt_fatal "Authentication preflight reached the verification page, but its success marker was absent. Refresh the saved login session."
        ;;
      3??)
        CURRENT_URL="$(python3 - "$CURRENT_URL" "$AUTH_TMP/response.headers" "$NORMALIZED" <<'PYEOF'
import pathlib, sys
from urllib.parse import urljoin, urlsplit
current, headers_path, expected_host = sys.argv[1:]
location = ""
for line in pathlib.Path(headers_path).read_text(encoding="iso-8859-1").splitlines():
    if line.lower().startswith("location:"):
        location = line.split(":", 1)[1].strip()
if not location:
    raise SystemExit("Redirect response did not include a Location header.")
next_url = urljoin(current, location)
parsed = urlsplit(next_url)
try:
    port = parsed.port
except ValueError:
    raise SystemExit("Redirect URL has an invalid port.")
if parsed.scheme.lower() != "https" or parsed.hostname is None or parsed.hostname.lower().rstrip(".") != expected_host or port not in (None, 443) or parsed.username or parsed.password or parsed.fragment:
    raise SystemExit("Authentication redirect left the exact HTTPS target host; refusing to forward cookies.")
print(next_url)
PYEOF
)" || hunt_fatal "Authentication verification redirected outside the exact HTTPS target host or returned an unsafe redirect."
        ;;
      *)
        hunt_fatal "Authentication preflight returned HTTP $HTTP_CODE; refusing to run an unauthenticated Nikto scan."
        ;;
    esac
  done
  [ "$AUTH_OK" -eq 1 ] || hunt_fatal "Authentication preflight exceeded five same-host redirects."
  echo "Authentication: verified (success marker found on $CURRENT_URL)"
  AUTH_EVIDENCE="$OUT/authenticated-endpoint.txt"
  SAFE_TEST_URL="$(python3 - "$CURRENT_URL" <<'PYEOF'
import sys
from urllib.parse import urlsplit
p = urlsplit(sys.argv[1])
print(f"{p.scheme}://{p.netloc}{p.path or '/'}")
PYEOF
)"
  {
    printf 'endpoint=%s\n' "$SAFE_TEST_URL"
    printf 'preflight=verified\n'
    printf 'preflight_http_status=%s\n' "$HTTP_CODE"
    printf 'preflight_marker=matched\n'
  } > "$AUTH_EVIDENCE"
  chmod 600 "$AUTH_EVIDENCE"
fi

echo "Nikto target: https://$NORMALIZED:443"
echo "Request pacing: 1 second; maximum runtime: 300 seconds"
[ "$AUTHFLAG" -eq 1 ] && echo "Authentication: saved host-bound session" || echo "Authentication: none"
# Tuning 1/2/3/b covers interesting files, misconfiguration, information
# disclosure and software identification. DoS and other intrusive categories
# are excluded. Explicit config disables update prompts and telemetry checks.
NIKTO_STDOUT="$AUTH_TMP/nikto.stdout"
NIKTO_STDERR="$AUTH_TMP/nikto.stderr"
DIAG="$OUT/nikto.runtime.log"

if nikto -config "$CONFIG" -host "$NORMALIZED" -port 443 -ssl \
  -nointeractive -nocheck -maxtime 300s -Pause 1 -timeout 10 \
  -Tuning 123b -Format txt -output "$OUT/nikto.txt" \
  >"$NIKTO_STDOUT" 2>"$NIKTO_STDERR"; then
  EXIT_CODE=0
else
  EXIT_CODE=$?
fi

if [ "$AUTHFLAG" -eq 1 ]; then
  hunt_stop_check
  POST_HTTP_CODE="$(curl -sS --connect-timeout 10 --max-time 20 \
    -D "$AUTH_TMP/postflight.headers" -o "$AUTH_TMP/postflight.body" -w '%{http_code}' \
    -H "@$AUTH_TMP/cookie.header" "$CURRENT_URL")" || POST_HTTP_CODE="000"
  if [[ "$POST_HTTP_CODE" =~ ^2[0-9][0-9]$ ]] && grep -Fq -- "$SUCCESS_STRING" "$AUTH_TMP/postflight.body"; then
    printf 'postflight=verified\npostflight_http_status=%s\npostflight_marker=matched\n' \
      "$POST_HTTP_CODE" >> "$AUTH_EVIDENCE"
    echo "Authentication postflight: verified"
  else
    printf 'postflight=not_verified\npostflight_http_status=%s\npostflight_marker=not_matched\n' \
      "$POST_HTTP_CODE" >> "$AUTH_EVIDENCE"
    hunt_warn "Authenticated endpoint could not be re-verified after Nikto; treat authenticated coverage as incomplete."
  fi
fi

{
  printf '%s\n' '=== Nikto stdout ==='
  cat "$NIKTO_STDOUT"
  printf '%s\n' '=== Nikto stderr ==='
  cat "$NIKTO_STDERR"
} > "$DIAG"
chmod 600 "$DIAG"
hunt_stop_check
runner_mark_done "$STAGE_DIR" "$EXIT_CODE"
hunt_info "Nikto complete. Output: $OUT/nikto.txt"
exit "$EXIT_CODE"
