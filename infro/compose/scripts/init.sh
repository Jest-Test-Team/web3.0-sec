#!/usr/bin/env bash
# Generates every secret the compose stack needs, once:
#   secrets/  (mode 700)  MCP bearer-token hashes, evidence signing key, payment key, decision-log key,
#                          Grafana admin password
#   .env      (mode 600)  service API keys and the Postgres password
# Re-running keeps existing secrets; delete a file to rotate it. Keys are generated with the `ceg`
# image built from this repository, so nothing leaves your machine.
set -euo pipefail
cd "$(dirname "$0")/.."
umask 077

need() { command -v "$1" >/dev/null || { echo "missing $1" >&2; exit 1; }; }
need docker
need openssl
rand() { openssl rand -hex "${1:-24}"; }
sha256() { printf '%s' "$1" | openssl dgst -sha256 -r | cut -d' ' -f1; }

mkdir -p secrets work
chmod 700 secrets

if [[ ! -f .env ]]; then
  cp .env.example .env
  chmod 600 .env
fi
set_env() { # set KEY only if empty
  local k=$1 v=$2
  if grep -qE "^${k}=.+" .env; then return; fi
  if grep -qE "^${k}=" .env; then
    sed -i.bak "s|^${k}=.*|${k}=${v}|" .env && rm -f .env.bak
  else
    echo "${k}=${v}" >> .env
  fi
}
set_env CEG_POSTGRES_PASSWORD "$(rand 24)"
set_env CEG_INTEL_API_KEY "$(rand 24)"
set_env CEG_TEMPORAL_READ_KEYS "$(rand 24)"
set_env CEG_TEMPORAL_WRITE_KEYS "$(rand 24)"
set_env CEG_STABLECOIN_API_KEYS "$(rand 24)"
set_env CEG_TRAVELRULE_TOKENS "$(rand 24)"
set_env CEG_ATTEST_API_KEYS "$(rand 24)"
set_env CEG_PAYMENT_GATEWAY_TOKENS "research-bot:$(rand 24)"

[[ -f secrets/grafana_admin_password ]] || rand 16 > secrets/grafana_admin_password

if [[ ! -f secrets/mcp_tokens.json ]]; then
  token=$(rand 32)
  printf '{"%s": "analyst"}\n' "$(sha256 "$token")" > secrets/mcp_tokens.json
  printf '%s\n' "$token" > secrets/mcp_analyst_token
  echo "MCP bearer token for principal 'analyst' saved to secrets/mcp_analyst_token"
fi

# Keys come from the ceg CLI image (built from this checkout).
if [[ ! -f secrets/evidence_key.json || ! -f secrets/pay_key || ! -f secrets/pay_log_key.json ]]; then
  docker compose --profile tools build ceg
  ceg() { docker compose --profile tools run --rm -T --user "$(id -u):$(id -g)" \
            -v "$PWD/secrets:/secrets" ceg "$@"; }
  [[ -f secrets/evidence_key.json ]] || ceg evidence keygen -o /secrets/evidence_key.json >/dev/null
  [[ -f secrets/pay_key ]] || ceg pay keygen -out /secrets/pay_key
  [[ -f secrets/pay_log_key.json ]] || ceg sign keygen -alg ml-dsa-65+ed25519 -out /secrets/pay_log_key.json >/dev/null
fi
# Containers run as fixed non-root users; the secrets directory itself stays 700.
chmod 644 secrets/* 2>/dev/null || true
chmod 600 .env
echo "secrets ready: $(ls secrets | tr '\n' ' ')"
echo "next: docker compose up -d --build"
