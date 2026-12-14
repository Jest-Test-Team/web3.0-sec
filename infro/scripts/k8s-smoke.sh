#!/usr/bin/env bash
# Smoke-tests a Kubernetes deployment through the gateway (port-forward), with the API keys from
# the platform secret. usage: infro/scripts/k8s-smoke.sh [NAMESPACE] [SECRET] [RELEASE]
#   defaults: ceg  ceg-platform (Terraform; Helm: <release>-secrets; plain manifests: ceg-secrets)  ceg
set -uo pipefail
ns=${1:-ceg}; secret=${2:-ceg-platform}; release=${3:-ceg}
kc=(kubectl -n "$ns" ${KUBE_CONTEXT:+--context "$KUBE_CONTEXT"})
get() { "${kc[@]}" get secret "$secret" -o "jsonpath={.data.$1}" | base64 -d; }
port=${PORT:-18080}
"${kc[@]}" port-forward "svc/$release-gateway" "$port:80" >/dev/null 2>&1 &
pf=$!
trap 'kill $pf 2>/dev/null' EXIT
for _ in $(seq 1 30); do curl -fs "http://127.0.0.1:$port/healthz" >/dev/null 2>&1 && break; sleep 1; done
base="http://127.0.0.1:$port"
repo=$(cd "$(dirname "$0")/../.." && pwd)
c() { curl -fsS --max-time 20 "$@"; }
failures=0
check() { local name=$1; shift
  if out=$("$@" 2>&1); then printf '  %-24s ok\n' "$name"; else printf '  %-24s FAILED %s\n' "$name" "${out:0:200}"; failures=$((failures + 1)); fi; }
grep_() { local pat=$1; shift; c "$@" | grep -q "$pat"; }
addr=0xd3dfe119538e4c935d507c6d9bb6a336af25f874
read_key=$(get temporal-read-keys); write_key=$(get temporal-write-keys)

check "gateway"               c "$base/healthz"
for svc in intel temporal stablecoin travelrule pay attest; do check "$svc /healthz" c "$base/$svc/healthz"; done
check "E1 intel risk"         grep_ '"data"' -H "X-API-Key: $(get intel-api-key)" "$base/intel/v1/addresses/ethereum/$addr/risk"
check "N4 temporal ingest"    c -H "Authorization: Bearer $write_key" -H 'content-type: application/json' \
  -d "[{\"chain\":\"ethereum\",\"address\":\"$addr\",\"source\":\"smoke\",\"name\":\"exchange\",\"category\":\"exchange\",\"valid_from\":\"2026-01-01T00:00:00Z\"}]" "$base/temporal/v1/labels"
sleep 1.1  # as_of has 1 s resolution; a label recorded this second is (correctly) not yet known
check "N4 temporal as-of"     grep_ exchange -H "Authorization: Bearer $read_key" "$base/temporal/v1/labels/ethereum/$addr?as_of=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
check "H4 stablecoin assess"  grep_ '"level"' -H "Authorization: Bearer $(get stablecoin-api-keys)" -H 'content-type: application/json' \
  --data-binary @"$repo/services/stablecoin-risk/examples/healthy.json" "$base/stablecoin/v1/assess"
check "H8 travelrule decide"  grep_ '[Aa][Ll][Ll][Oo][Ww]' -H "Authorization: Bearer $(get travelrule-tokens)" \
  --data-binary @"$repo/go/travelrule/examples/transfer-eu-hosted.json" "$base/travelrule/v1/decide"
check "N8 attest nonce"       grep_ nonce -X POST -H "Authorization: Bearer $(get attest-api-keys)" "$base/attest/v1/nonce"
token=$(get mcp-analyst-token)
for m in intel investigation; do
  check "MCP $m tools/list"   grep_ '"tools"' -H "Authorization: Bearer $token" -H 'content-type: application/json' \
    -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}' "$base/mcp/$m"
done
if (( failures )); then echo "$failures check(s) failed"; exit 1; fi
echo "all checks passed"
