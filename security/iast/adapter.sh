#!/usr/bin/env bash
# IAST adapter for the security-test target (deploy/compose/security-test.yml).
#
#   security/iast/adapter.sh <base-url>
#
# IAST needs an agent inside the running target that watches requests flow through the code.
# The adapter drives integration traffic over every API route (normal values plus tainted
# inputs) and then asks the configured provider for its findings.
#
# Providers (IAST_PROVIDER):
#   none (default)  No agent is available for this target. The DongTai Go agent does not work
#                   reliably with Go 1.27, so the run is reported as UNSUPPORTED, never PASS:
#                   traffic was exercised, but nothing observed it.
#
# To add a provider: instrument the image built from deploy/docker/go-service.Dockerfile, add a
# case below that collects the agent's findings into $IAST_REPORT_DIR, and set status to PASS
# (no findings) or FAIL (findings).
#
# Writes iast.md and iast.json to IAST_REPORT_DIR (default: current directory).
# Exit status: 1 when the target fails the integration traffic or the provider reports
# findings, 0 otherwise (including UNSUPPORTED).
set -euo pipefail

base="${1:-}"
[[ "$base" =~ ^https?://[^[:space:]]+$ ]] || { echo "usage: $0 <base-url>" >&2; exit 2; }
base="${base%/}"
provider="${IAST_PROVIDER:-none}"
out="${IAST_REPORT_DIR:-.}"
mkdir -p "$out"

addr='0x0000000000000000000000000000000000000001'
paths=(
  /healthz
  /openapi.yaml
  /v1/usage
  "/v1/addresses/ethereum/$addr/risk"
  "/v1/addresses/ethereum/$addr/labels"
  "/v1/addresses/ethereum/$addr/sanctions"
  "/v1/addresses/ethereum/$addr/behavior"
  "/v1/addresses/ethereum/$addr/fund-flow?depth=2&limit=10"
  # Tainted inputs, so an agent can trace them from source to sink.
  "/v1/addresses/ethereum/0x1%27%20OR%20%271%27%3D%271/risk"
  "/v1/addresses/ethereum/..%2F..%2Fetc%2Fpasswd/labels"
  "/v1/addresses/ethereum/$addr/fund-flow?depth=9"
  "/v1/addresses/ethereum/$addr/fund-flow?from_ts=not-a-number"
)

errors=0
requests=0
for path in "${paths[@]}"; do
  status="$(curl -sS --max-time 15 -o /dev/null -w '%{http_code}' "$base$path" || echo 000)"
  requests=$((requests + 1))
  if ! [[ "$status" =~ ^[1-4][0-9][0-9]$ ]]; then
    echo "::error::IAST traffic: $path answered $status"
    errors=$((errors + 1))
  fi
done

case "$provider" in
  none)
    status=UNSUPPORTED
    detail="no IAST agent for the Go target (DongTai Go agent unsupported on Go 1.27); traffic exercised but not observed"
    ;;
  *)
    status=UNSUPPORTED
    detail="unknown IAST provider '$provider'"
    ;;
esac
if [[ "$errors" -gt 0 ]]; then
  status=FAIL
  detail="$errors of $requests integration requests failed with a server error or no response"
fi

{
  echo "### IAST — provider \`$provider\`"
  echo
  echo "| Status | Requests | Server errors | Detail |"
  echo "|--------|---------:|--------------:|--------|"
  echo "| $status | $requests | $errors | $detail |"
} | tee "$out/iast.md"
jq -n --arg provider "$provider" --arg status "$status" --arg detail "$detail" \
  --argjson requests "$requests" --argjson errors "$errors" \
  '{provider: $provider, status: $status, requests: $requests, server_errors: $errors, detail: $detail}' >"$out/iast.json"

[[ "$status" != FAIL ]]
