#!/usr/bin/env bash
# Generates the signing keys the platform needs, with the `ceg` image built from this checkout:
#   evidence-key.json  H5 investigation MCP: seals case evidence (N1 bundle key)
#   pay-key            H1 payment gateway: payer key (secp256k1, hex)
#   pay-log-key.json   H1 payment gateway: decision-log key (ML-DSA-65 + Ed25519)
# usage: infro/scripts/gen-keys.sh [OUT_DIR]   (default infro/.keys, mode 700; existing files are kept)
set -euo pipefail
repo=$(cd "$(dirname "$0")/../.." && pwd)
out=${1:-$repo/infro/.keys}
umask 077
mkdir -p "$out"
chmod 700 "$out"
out=$(cd "$out" && pwd)
image=${CEG_IMAGE:-ceg/ceg:dev}
if ! docker image inspect "$image" >/dev/null 2>&1; then
  docker build -f "$repo/infro/docker/ceg.Dockerfile" -t "$image" "$repo"
fi
ceg() { docker run --rm --user "$(id -u):$(id -g)" --read-only --cap-drop ALL --network none -v "$out:/keys" "$image" "$@"; }
[[ -f $out/evidence-key.json ]] || ceg evidence keygen -o /keys/evidence-key.json >/dev/null
[[ -f $out/pay-key ]] || ceg pay keygen -out /keys/pay-key
[[ -f $out/pay-log-key.json ]] || ceg sign keygen -alg ml-dsa-65+ed25519 -out /keys/pay-log-key.json >/dev/null
rm -f "$out"/*.pub.json.tmp
echo "keys in $out:"
ls -1 "$out"
