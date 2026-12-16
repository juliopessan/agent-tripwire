#!/usr/bin/env bash
# 1. Prove gitleaks catches a secret that was committed and then deleted.
# 2. Scan the full history of this repository.
# Needs gitleaks, git and python3 on PATH. Set GITLEAKS to use another binary.
set -euo pipefail

gitleaks="${GITLEAKS:-gitleaks}"
leak_code=42 # distinct from 1, so a crash is never mistaken for a finding

scan() {
  "$gitleaks" git "$1" --no-banner --redact --ignore-gitleaks-allow --exit-code "$leak_code"
}

canary="$(mktemp -d)"
trap 'rm -rf "$canary"' EXIT
commit() {
  git -C "$canary" add -A
  git -C "$canary" -c user.name=canary -c user.email=canary@example.invalid \
    -c commit.gpgsign=false commit -qm "$1"
}
git -C "$canary" init -q
# Random and never valid. Built at run time, so no fake secret lives in this repo.
python3 - "$canary/config.env" <<'PY'
import secrets, string, sys
token = "".join(secrets.choice(string.ascii_letters + string.digits) for _ in range(36))
open(sys.argv[1], "w").write(f"GITHUB_TOKEN=ghp_{token}\n")
PY
commit "leak"
rm "$canary/config.env"
commit "delete the leak" 2>/dev/null

echo "== self-test: the planted secret must be found"
code=0
scan "$canary" >/dev/null 2>&1 || code=$?
if [ "$code" -ne "$leak_code" ]; then
  echo "FAIL: scanner missed the planted secret (exit $code). Do not trust this scan." >&2
  exit 1
fi
echo "OK"

echo "== scanning this repository, full history"
code=0
scan . || code=$?
if [ "$code" -eq "$leak_code" ]; then
  echo "FAIL: secret found. Revoke it first; deleting the file does not invalidate it." >&2
  exit 1
fi
exit "$code"
