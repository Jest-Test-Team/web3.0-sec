#!/usr/bin/env sh
# Runs the PKCS#11 signer test against SoftHSM2 in a throwaway Debian container (cgo + softhsm2).
# Usage: services/payment-gateway/scripts/test-pkcs11.sh   (from anywhere; needs Docker)
set -eu
root=$(cd "$(dirname "$0")/../../.." && pwd)
image=${GO_IMAGE:-golang:1.27.1-bookworm}
exec docker run --rm -v "$root":/src:ro -w /src/services/payment-gateway \
  -e GOFLAGS=-buildvcs=false -e PGW_PKCS11_MODULE=/usr/lib/softhsm/libsofthsm2.so \
  -e PGW_PKCS11_TOKEN=pgw-test -e PGW_PKCS11_PIN=1234 "$image" sh -ec '
    apt-get update -qq >/dev/null && apt-get install -y -qq softhsm2 >/dev/null
    mkdir -p /var/lib/softhsm/tokens
    softhsm2-util --init-token --free --label pgw-test --pin 1234 --so-pin 5678 >/dev/null
    go test -count=1 -tags pkcs11 -run PKCS11 -v ./signer/'
