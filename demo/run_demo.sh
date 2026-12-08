#!/usr/bin/env bash
# End-to-end demo. Starts from a clean state every time so the output is
# reproducible, then saves everything to docs/demo-output.txt.
set -euo pipefail
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1   # Git Bash on Windows: don't rewrite /paths

OUT=docs/demo-output.txt
mkdir -p docs

echo ">> resetting lab state"
docker compose --profile tools down -v --remove-orphans >/dev/null 2>&1 || true
rm -rf demo/out

echo ">> building and starting api + nginx lab"
docker compose up -d --build --wait api lab

{
  echo "# HybridPKI mTLS demo - captured $(date -u '+%Y-%m-%d %H:%M UTC')"
  docker compose run --rm -T client sh demo/client.sh normal

  serial=$(tr -d '\r\n' < demo/out/pqc/client.serial)
  printf '\n===== 6. Revoke the PQC client certificate (%s) through the API =====\n' "$serial"
  docker compose run --rm -T client curl -sS -X POST \
    -H 'content-type: application/json' -d '{"reason":"keyCompromise"}' \
    "http://api:8000/certs/$serial/revoke"
  echo
  docker compose run --rm -T init >/dev/null          # writes the fresh CRLs
  docker compose exec -T lab nginx -s reload 2>/dev/null
  sleep 1

  docker compose run --rm -T client sh demo/client.sh revoked
} 2>&1 | grep -v -E "level=warning|^ Container " | tee "$OUT"

echo ">> saved to $OUT  (lab is still running: docker compose down -v to stop)"
