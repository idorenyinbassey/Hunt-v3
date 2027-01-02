#!/usr/bin/env bash
# Run HUNT V2's offline regression suite. No target traffic is generated.
set -Eeuo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
cd "$ROOT"

pass=0
fail=0
skip=0

run_test() {
  local script="$1"
  echo
  echo "===== $script ====="
  if bash "$ROOT/tests/$script"; then
    pass=$((pass + 1))
  else
    echo "FAILED: $script" >&2
    fail=$((fail + 1))
  fi
}

# Catch syntax errors before executing tests.
while IFS= read -r -d '' script; do
  if ! bash -n "$script"; then
    echo "Syntax check failed: $script" >&2
    fail=$((fail + 1))
  fi
done < <(find "$ROOT" -type f -name '*.sh' -not -path '*/.git/*' -print0)

run_test test-labels.sh
run_test test-scope.sh
run_test test-url-scope-parser.sh
run_test test-safety.sh
run_test test-stop-menu.sh
run_test test-runner.sh
run_test test-report.sh
run_test test-recon-failure-handling.sh
run_test test-scan-ffuf.sh
run_test test-nikto.sh
run_test test-nikto-cookie-policy.sh
run_test test-nuclei-picker.sh
run_test test-setup-fixes.sh
run_test test-platform-detect.sh
run_test test-package-maps.sh
run_test test-setup-base-packages.sh
run_test test-setup-go-env.sh
run_test test-setup-python-tools.sh
run_test test-setup-pip-tools.sh
run_test test-setup-small-fixes.sh
run_test test-setup-hydra.sh
run_test test-setup-caido-metasploit.sh
run_test test-update-platform.sh
run_test test-update-caido-metasploit.sh
run_test test-auth-hardening.sh
run_test test-request-budget.sh
run_test test-persistent-budget.sh
run_test test-ai-agent.sh
run_test test-amass-host-filter.sh
run_test test-hunt-banner.sh
run_test test-terminal-banner.sh
run_test test-hybrid-router.sh
run_test test-routing-preferences.sh

if command -v age >/dev/null 2>&1 && command -v expect >/dev/null 2>&1; then
  run_test test-provider-vault.sh
  run_test test-session.sh
else
  echo
  echo "SKIPPED: encrypted provider-vault and session tests require both age and expect."
  echo "Install them to exercise authenticated encryption and passphrase handling."
  skip=$((skip + 2))
fi

echo
echo "HUNT V2 regression summary: $pass passed, $fail failed, $skip skipped"
[ "$fail" -eq 0 ]
