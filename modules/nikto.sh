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
printf '\nUPDATES=no\nPROMPTS=no\n' >> "$CONFIG"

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
fi

hunt_active_gate "Nikto web checks against https://$NORMALIZED (single host, bounded 5-minute run)" || exit 1
hunt_stop_check

echo "Nikto target: https://$NORMALIZED:443"
echo "Request pacing: 1 second; maximum runtime: 300 seconds"
[ "$AUTHFLAG" -eq 1 ] && echo "Authentication: saved host-bound session" || echo "Authentication: none"
# Tuning 1/2/3/b covers interesting files, misconfiguration, information
# disclosure and software identification. DoS and other intrusive categories
# are excluded. Explicit config disables update prompts and telemetry checks.
if nikto -config "$CONFIG" -host "$NORMALIZED" -port 443 -ssl \
  -nointeractive -nocheck -maxtime 300s -Pause 1 -timeout 10 \
  -Tuning 123b -Format txt -output "$OUT/nikto.txt"; then
  EXIT_CODE=0
else
  EXIT_CODE=$?
fi
hunt_stop_check
runner_mark_done "$STAGE_DIR" "$EXIT_CODE"
hunt_info "Nikto complete. Output: $OUT/nikto.txt"
exit "$EXIT_CODE"
