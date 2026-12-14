#!/usr/bin/env bash
# Calls every core service through the gateway with the generated credentials. Exit 1 on any failure.
set -uo pipefail
cd "$(dirname "$0")/.."
set -a; . ./.env; set +a
host=${CEG_DOMAIN:-localhost}
port=${CEG_HTTPS_PORT:-8443}
base="https://$host:$port"
# Caddy's internal CA is not in the system trust store: --insecure only for this local check.
c() { curl -fsS --insecure --max-time 20 --resolve "$host:$port:127.0.0.1" "$@"; }
failures=0
check() { # check NAME COMMAND...
  local name=$1; shift
  if out=$("$@" 2>&1); then printf '  %-24s ok\n' "$name"; else printf '  %-24s FAILED %s\n' "$name" "${out:0:200}"; failures=$((failures + 1)); fi
}
grep_() { local pat=$1; shift; c "$@" | grep -q "$pat"; }
addr=0xd3dfe119538e4c935d507c6d9bb6a336af25f874

check "gateway"                c "$base/healthz"
for svc in intel temporal stablecoin travelrule pay attest; do
  check "$svc /healthz"        c "$base/$svc/healthz"
done
check "E1 intel risk"          grep_ '"data"' -H "X-API-Key: $CEG_INTEL_API_KEY" "$base/intel/v1/addresses/ethereum/$addr/risk"
check "N4 temporal ingest"     c -H "Authorization: Bearer ${CEG_TEMPORAL_WRITE_KEYS%%,*}" -H 'content-type: application/json' \
  -d "[{\"chain\":\"ethereum\",\"address\":\"$addr\",\"source\":\"smoke\",\"name\":\"exchange\",\"category\":\"exchange\",\"valid_from\":\"2026-01-01T00:00:00Z\"}]" \
  "$base/temporal/v1/labels"
sleep 1.1  # as_of has 1 s resolution; a label recorded this second is (correctly) not yet known
check "N4 temporal as-of"      grep_ exchange -H "Authorization: Bearer ${CEG_TEMPORAL_READ_KEYS%%,*}" \
  "$base/temporal/v1/labels/ethereum/$addr?as_of=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
check "H4 stablecoin assess"   grep_ '"level"' -H "Authorization: Bearer ${CEG_STABLECOIN_API_KEYS%%,*}" -H 'content-type: application/json' \
  --data-binary @../../services/stablecoin-risk/examples/healthy.json "$base/stablecoin/v1/assess"
check "H8 travelrule decide"   grep_ '[Aa][Ll][Ll][Oo][Ww]' -H "Authorization: Bearer ${CEG_TRAVELRULE_TOKENS%%,*}" \
  --data-binary @../../go/travelrule/examples/transfer-eu-hosted.json "$base/travelrule/v1/decide"
check "N8 attest nonce"        grep_ nonce -X POST -H "Authorization: Bearer ${CEG_ATTEST_API_KEYS%%,*}" "$base/attest/v1/nonce"
token=$(cat secrets/mcp_analyst_token)
for m in intel investigation; do
  check "MCP $m tools/list"    grep_ '"tools"' -H "Authorization: Bearer $token" -H 'content-type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' "$base/mcp/$m"
done
check "MCP rejects no token"   bash -c "! curl -fsS --insecure --resolve $host:$port:127.0.0.1 -d '{}' $base/mcp/intel"
if (( failures )); then echo "$failures check(s) failed"; exit 1; fi
echo "all checks passed"
