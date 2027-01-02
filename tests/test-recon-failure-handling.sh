#!/usr/bin/env bash
# Regression test for a real bug found in production use: the original
# recon.sh wrapped its whole pipeline in `{ ...many commands... } > log ||
# EXIT_CODE=$?`. Under `set -e`, that pattern silently swallowed a failure
# in any command except the LAST one in the block -- set -e doesn't trigger
# inside a compound command used as an || operand, and the compound
# command's own exit status is just whatever its last command returned.
# So httpx could crash, producing an empty httpx_full.txt, while gau/
# katana/gf/nuclei (running afterward) still succeeded -- and the script
# reported EXIT_CODE=0, "recon complete". This test drives recon.sh against
# stubbed tools and asserts a mid-pipeline crash is now actually caught,
# while a genuine zero-results run is NOT misreported as a failure.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
pass=0; fail=0
check() { if [ "$1" -eq 0 ]; then echo "PASS: $2"; pass=$((pass+1)); else echo "FAIL: $2"; fail=$((fail+1)); fi; }

FAKEBIN="$(mktemp -d)"
cat > "$FAKEBIN/subfinder" << 'EOF'
#!/bin/bash
for a in "$@"; do [ "$prev" = "-d" ] && DOM="$a"; prev="$a"; done
sleep "${FAKE_RECON_DELAY:-0}"
echo "sub1.$DOM"; echo "outside.invalid"; exit 0
EOF
cat > "$FAKEBIN/assetfinder" << 'EOF'
#!/bin/bash
echo "sub2.${@: -1}"; exit 0
EOF
cat > "$FAKEBIN/dnsx" << 'EOF'
#!/bin/bash
LF=""; while [ $# -gt 0 ]; do [ "$1" = "-l" ] && LF="$2"; shift; done
cp "$LF" "$FAKE_DNSX_INPUT_CAPTURE"
cat "$LF"; exit 0
EOF
cat > "$FAKEBIN/httpx" << 'EOF'
#!/bin/bash
[ "${1:-}" = "-h" ] && { echo "-sf -nfs"; exit 0; }
LF=""; OF=""
while [ $# -gt 0 ]; do case "$1" in -l) LF="$2"; shift;; -o) OF="$2"; shift;; esac; shift; done
if [ "${FAKE_HTTPX_FAIL:-0}" = "1" ]; then echo "fake crash" >&2; exit 1; fi
[ -z "${FAKE_HTTPX_INPUT_CAPTURE:-}" ] || cp "$LF" "$FAKE_HTTPX_INPUT_CAPTURE"
: > "$OF"
if [ "${FAKE_HTTPX_EMPTY:-0}" = "1" ]; then exit 0; fi
while IFS= read -r h; do
  case "$h" in http://*|https://*) url="$h" ;; *) url="http://$h" ;; esac
  echo "$url [200]" >> "$OF"
done < "$LF"
exit 0
EOF
cat > "$FAKEBIN/gau" << 'EOF'
#!/bin/bash
echo "http://sub1.${@: -1}/page"
echo "http://sub1.${@: -1}/search?q=gf-test"
echo "https://outside.invalid/archive"
echo "https://outside.invalid/search?q=outside-test"
exit 0
EOF
cat > "$FAKEBIN/age" << 'EOF'
#!/bin/bash
if [ "${1:-}" = "-d" ]; then
  cat "$FAKE_AGE_PAYLOAD"
  exit 0
fi
echo "unexpected fake age invocation" >&2
exit 2
EOF
cat > "$FAKEBIN/katana" << 'EOF'
#!/bin/bash
if [ "${1:-}" = "-h" ]; then echo "-cs, -crawl-scope"; exit 0; fi
while [ $# -gt 0 ]; do
  if [ "$1" = "-cs" ]; then cp "$2" "$FAKE_KATANA_SCOPE_CAPTURE"; shift 2; else shift; fi
done
echo "[katana ran]" >&2; exit 0
EOF
cat > "$FAKEBIN/gf" << 'EOF'
#!/bin/bash
pattern="${1:-}"
if [ "$pattern" = "xss" ]; then
  while IFS= read -r url; do
    case "$url" in
      *'?q='*|*'&q='*) printf '%s\n' "$url" ;;
    esac
  done
fi
exit 0
EOF
cat > "$FAKEBIN/nuclei" << 'EOF'
#!/bin/bash
OF=""; while [ $# -gt 0 ]; do [ "$1" = "-o" ] && OF="$2"; shift; done
: > "$OF"; echo "[nuclei ran]" >&2
[ "${FAKE_NUCLEI_FAIL:-0}" = "1" ] && exit 9
exit 0
EOF
cat > "$FAKEBIN/anew" << 'EOF'
#!/bin/bash
f="$1"; touch "$f"
while IFS= read -r line; do
  grep -qxF "$line" "$f" 2>/dev/null || { echo "$line" >> "$f"; echo "$line"; }
done
exit 0
EOF
chmod +x "$FAKEBIN"/*

LABEL="recontest-$(date +%s)-$-${RANDOM}-$(od -An -N4 -tu4 /dev/urandom | tr -d ' ')"
OUT_CRASH="$(mktemp)"
OUT_EMPTY="$(mktemp)"
OUT_NORMAL="$(mktemp)"
OUT_CONCURRENT_FIRST="$(mktemp)"
OUT_CONCURRENT_SECOND="$(mktemp)"
FAKE_KATANA_SCOPE_CAPTURE="$(mktemp)"
FAKE_DNSX_INPUT_CAPTURE="$(mktemp)"
FAKE_HTTPX_INPUT_CAPTURE="$(mktemp)"
FAKE_AGE_PAYLOAD="$(mktemp)"
SCOPE_FILE="$(mktemp)"
printf 'fakecorp.test\n*.fakecorp.test\n' > "$SCOPE_FILE"
export HUNT_SCOPE_FILE="$SCOPE_FILE"
export FAKE_KATANA_SCOPE_CAPTURE FAKE_DNSX_INPUT_CAPTURE FAKE_HTTPX_INPUT_CAPTURE FAKE_AGE_PAYLOAD
cleanup() {
  rm -rf "$ROOT/targets/$LABEL" "$ROOT/runs/$LABEL" "$FAKEBIN"
  rm -f "$ROOT/private/locks/recon-$LABEL.lock" "$OUT_CRASH" "$OUT_EMPTY" "$OUT_NORMAL" "$OUT_CONCURRENT_FIRST" "$OUT_CONCURRENT_SECOND" "$FAKE_KATANA_SCOPE_CAPTURE" "$FAKE_DNSX_INPUT_CAPTURE" "$FAKE_HTTPX_INPUT_CAPTURE" "$FAKE_AGE_PAYLOAD" "$SCOPE_FILE"
}
trap cleanup EXIT

# --- Critical failure: httpx crashes mid-pipeline ---
rm -rf "$ROOT/targets/$LABEL" "$ROOT/runs/$LABEL"
CODE=0
FAKE_HTTPX_FAIL=1 PATH="$FAKEBIN:$PATH" bash "$ROOT/modules/recon.sh" fakecorp.test "$LABEL" >"$OUT_CRASH" 2>&1 || CODE=$?
check $([ "$CODE" -ne 0 ] && echo 0 || echo 1) "httpx crash: recon.sh exits non-zero (was silently 0 before the fix)"
STATUS=$(cat "$ROOT/runs/$LABEL"/*/recon/.status 2>/dev/null || echo "")
check $([ "$STATUS" = "FAILED (exit 1)" ] && echo 0 || echo 1) "httpx crash: stage status recorded as FAILED (got: $STATUS)"
check $([ ! -f "$ROOT/targets/$LABEL/recon/live_this_run.txt" ] && echo 0 || echo 1) "httpx crash: katana/nuclei did not run on top of a failed probe"


# --- Legitimate zero-results: httpx runs cleanly, finds nothing ---
rm -rf "$ROOT/targets/$LABEL" "$ROOT/runs/$LABEL"
CODE=0
FAKE_HTTPX_EMPTY=1 PATH="$FAKEBIN:$PATH" bash "$ROOT/modules/recon.sh" fakecorp.test "$LABEL" >"$OUT_EMPTY" 2>&1 || CODE=$?
check $([ "$CODE" -eq 0 ] && echo 0 || echo 1) "httpx clean zero-results: recon.sh still exits 0 (not a failure)"
STATUS=$(cat "$ROOT/runs/$LABEL"/*/recon/.status 2>/dev/null || echo "")
check $([ "$STATUS" = "SUCCESS" ] && echo 0 || echo 1) "httpx clean zero-results: stage status recorded as SUCCESS (got: $STATUS)"


# --- Normal success path still works end to end ---
rm -rf "$ROOT/targets/$LABEL" "$ROOT/runs/$LABEL"
mkdir -p "$ROOT/targets/$LABEL/recon"
printf 'https://sub1.fakecorp.test/old\nhttps://outside.invalid/old\n' > "$ROOT/targets/$LABEL/recon/urls.txt"
printf 'https://sub1.fakecorp.test/xss\nhttps://outside.invalid/xss\n' > "$ROOT/targets/$LABEL/recon/gf_xss.txt"
CODE=0
PATH="$FAKEBIN:$PATH" bash "$ROOT/modules/recon.sh" fakecorp.test "$LABEL" >"$OUT_NORMAL" 2>&1 || CODE=$?
check $([ "$CODE" -eq 0 ] && echo 0 || echo 1) "normal run: exits 0"
LIVECOUNT=$([ -f "$ROOT/targets/$LABEL/recon/live_this_run.txt" ] && wc -l < "$ROOT/targets/$LABEL/recon/live_this_run.txt" || echo 0)
check $([ "$LIVECOUNT" -eq 3 ] && echo 0 || echo 1) "normal run: live_this_run.txt has the 3 expected hosts (got $LIVECOUNT)"

# Nuclei failure remains a visible independent stage while recon exits 0.
rm -rf "$ROOT/targets/$LABEL" "$ROOT/runs/$LABEL"
CODE=0
FAKE_NUCLEI_FAIL=1 PATH="$FAKEBIN:$PATH" bash "$ROOT/modules/recon.sh" fakecorp.test "$LABEL" >"$OUT_NORMAL" 2>&1 || CODE=$?
NUCLEI_STATUS="$(find "$ROOT/runs/$LABEL" -path '*/nuclei/.status' -type f -exec cat {} \; | tail -n1)"
check $([ "$CODE" -eq 0 ] && echo 0 || echo 1) "nuclei failure: recon still exits 0"
check $([ "$NUCLEI_STATUS" = "FAILED (exit 9)" ] && echo 0 || echo 1) "nuclei failure: separate stage status is recorded (got: $NUCLEI_STATUS)"
check $(grep -q "Nuclei stage FAILED (exit 9)" "$OUT_NORMAL" && echo 0 || echo 1) "nuclei failure: operator is told the stage failed"
check $(! grep -q "outside.invalid" "$ROOT/targets/$LABEL/recon/resolved.txt" "$ROOT/targets/$LABEL/recon/live_this_run.txt" 2>/dev/null && echo 0 || echo 1) "normal run: out-of-scope discovered host is filtered before DNS/HTTP probes"
check $(! grep -q "outside.invalid" "$FAKE_DNSX_INPUT_CAPTURE" && echo 0 || echo 1) "normal run: DNS resolver never receives out-of-scope discovered host"
check $(! grep -q "outside.invalid" "$ROOT/targets/$LABEL/recon/urls.txt" "$ROOT/targets/$LABEL/recon/gf_xss.txt" 2>/dev/null && echo 0 || echo 1) "normal run: archived and cumulative GF URLs are filtered to current scope"
check $(grep -Fqx "http://sub1.fakecorp.test/search?q=gf-test" "$ROOT/targets/$LABEL/recon/gf_xss.txt" && echo 0 || echo 1) "normal run: GF XSS extracts an in-scope query-parameter URL"
check $(grep -q "GF (xss): .* cumulative candidate URL(s)" "$OUT_NORMAL" && echo 0 || echo 1) "normal run: recon reports the cumulative GF XSS candidate count"
check $(grep -Fq '^https?://fakecorp\.test(?::[0-9]+)?(?:/|$)' "$FAKE_KATANA_SCOPE_CAPTURE" && echo 0 || echo 1) "normal run: Katana receives exact-host scope regex"
check $(grep -Fq '^https?://(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+fakecorp\.test(?::[0-9]+)?(?:/|$)' "$FAKE_KATANA_SCOPE_CAPTURE" && echo 0 || echo 1) "normal run: Katana receives explicit wildcard subdomain scope"
check $(! grep -q 'outside.invalid' "$FAKE_KATANA_SCOPE_CAPTURE" && echo 0 || echo 1) "normal run: Katana scope excludes out-of-scope hosts"

# Two recon runs for the same workspace must not mutate cumulative files
# concurrently. The first run pauses in fake subfinder while holding its lock.
FIRST_CODE=0
FAKE_RECON_DELAY=2 PATH="$FAKEBIN:$PATH" bash "$ROOT/modules/recon.sh" fakecorp.test "$LABEL" >"$OUT_CONCURRENT_FIRST" 2>&1 &
FIRST_PID=$!
LOCK_ACQUIRED=0
for attempt in {1..100}; do
  for status_file in "$ROOT/private/locks/recon-$LABEL.status."*; do
    [ -f "$status_file" ] && grep -qx "LOCKED" "$status_file" && LOCK_ACQUIRED=1
  done
  [ "$LOCK_ACQUIRED" -eq 1 ] && break
  sleep 0.02
done
check "$((1-LOCK_ACQUIRED))" "workspace lock: first run acquired its lock before second launch"
SECOND_CODE=0
PATH="$FAKEBIN:$PATH" bash "$ROOT/modules/recon.sh" fakecorp.test "$LABEL" >"$OUT_CONCURRENT_SECOND" 2>&1 || SECOND_CODE=$?
wait "$FIRST_PID" || FIRST_CODE=$?
check $([ "$FIRST_CODE" -eq 0 ] && echo 0 || echo 1) "workspace lock: first recon run completes"
check $([ "$SECOND_CODE" -ne 0 ] && grep -q "Another recon run is active" "$OUT_CONCURRENT_SECOND" && echo 0 || echo 1) "workspace lock: concurrent recon run is rejected"

# Authenticated HTTPX targets must be built from the resolved hosts produced
# by this run, not from a missing or stale resolved.txt snapshot.
mkdir -p "$ROOT/private/sessions/data" "$ROOT/private/sessions/metadata"
printf 'encrypted-placeholder' > "$ROOT/private/sessions/data/$LABEL.age"
chmod 600 "$ROOT/private/sessions/data/$LABEL.age"
printf 'label=%s\nhost=fakecorp.test\npayload_version=2\n' "$LABEL" > "$ROOT/private/sessions/metadata/$LABEL.meta"
chmod 600 "$ROOT/private/sessions/metadata/$LABEL.meta"
python3 - "$FAKE_AGE_PAYLOAD" "$LABEL" <<'PYEOF'
import json, sys
with open(sys.argv[1], "w", encoding="utf-8") as stream:
    json.dump({"version": 2, "label": sys.argv[2], "host": "fakecorp.test",
               "cookie": "Cookie: sessionid=fake-test",
               "cookies": [{"name": "sessionid", "value": "fake-test",
                            "domain": "fakecorp.test", "include_subdomains": False,
                            "path": "/", "secure": True, "expires": 0}]}, stream)
PYEOF
CODE=0
PATH="$FAKEBIN:$PATH" bash "$ROOT/modules/recon.sh" fakecorp.test "$LABEL" --auth >"$OUT_NORMAL" 2>&1 || CODE=$?
if [ "$CODE" -ne 0 ]; then
  echo "Authenticated recon transcript:"
  cat "$OUT_NORMAL"
fi
check $([ "$CODE" -eq 0 ] && echo 0 || echo 1) "authenticated recon: runs after creating a fresh resolved.txt"
check $(grep -qx 'https://fakecorp.test' "$FAKE_HTTPX_INPUT_CAPTURE" && echo 0 || echo 1) "authenticated recon: HTTPX input contains the root host"
check $(grep -qx 'https://sub1.fakecorp.test' "$FAKE_HTTPX_INPUT_CAPTURE" && echo 0 || echo 1) "authenticated recon: HTTPX input contains newly resolved subdomains"
check $(! grep -q 'outside.invalid' "$FAKE_HTTPX_INPUT_CAPTURE" && echo 0 || echo 1) "authenticated recon: HTTPX input excludes out-of-scope hosts"
rm -f "$ROOT/private/sessions/data/$LABEL.age" "$ROOT/private/sessions/metadata/$LABEL.meta"

rm -rf "$ROOT/targets/$LABEL" "$ROOT/runs/$LABEL"

echo
echo "recon failure-handling tests: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
