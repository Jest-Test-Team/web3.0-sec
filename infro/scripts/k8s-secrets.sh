#!/usr/bin/env bash
# Creates the two Secrets the plain manifests in infro/k8s expect (Helm and Terraform can create
# them for you instead):
#   ceg-secrets  API keys, Postgres password, MCP token hashes (random)
#   ceg-keys     signing keys from gen-keys.sh
# usage: infro/scripts/k8s-secrets.sh [NAMESPACE]      (needs kubectl, openssl, docker)
set -euo pipefail
ns=${1:-ceg}
here=$(cd "$(dirname "$0")" && pwd)
keys=${CEG_KEYS_DIR:-$here/../.keys}
"$here/gen-keys.sh" "$keys" >/dev/null
rand() { openssl rand -hex 24; }
if kubectl -n "$ns" get secret ceg-secrets >/dev/null 2>&1; then
  echo "secret $ns/ceg-secrets exists; delete it to rotate"
else
  token=$(openssl rand -hex 32)
  hash=$(printf '%s' "$token" | openssl dgst -sha256 -r | cut -d' ' -f1)
  kubectl -n "$ns" create secret generic ceg-secrets \
    --from-literal=postgres-password="$(rand)" \
    --from-literal=intel-api-key="$(rand)" \
    --from-literal=temporal-read-keys="$(rand)" \
    --from-literal=temporal-write-keys="$(rand)" \
    --from-literal=stablecoin-api-keys="$(rand)" \
    --from-literal=travelrule-tokens="$(rand)" \
    --from-literal=attest-api-keys="$(rand)" \
    --from-literal=payment-gateway-tokens="research-bot:$(rand)" \
    --from-literal=mcp-tokens.json="{\"$hash\": \"analyst\"}" \
    --from-literal=mcp-analyst-token="$token"
fi
kubectl -n "$ns" create secret generic ceg-keys \
  --from-file=evidence-key.json="$keys/evidence-key.json" \
  --from-file=pay-key="$keys/pay-key" \
  --from-file=pay-log-key.json="$keys/pay-log-key.json" \
  --dry-run=client -o yaml | kubectl -n "$ns" apply -f -
echo "MCP token: kubectl -n $ns get secret ceg-secrets -o jsonpath='{.data.mcp-analyst-token}' | base64 -d"
