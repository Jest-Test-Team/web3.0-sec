#!/usr/bin/env bash
# Build one product's WASM module and copy it to each destination.
# usage: tools/build-wasm.sh <feature> <dest.wasm>...
#
# Builds run inside a pinned Linux Rust container mounted at /src so the bytes are identical on
# every machine (macOS dev boxes and CI). Set CEG_WASM_NATIVE=1 to build with the host toolchain
# for quick local iteration; such builds are not byte-reproducible and must not be committed.
set -euo pipefail
cd "$(dirname "$0")/.."
feature="$1"; shift
image="rust:1.100.0-slim"
build='rustup target add wasm32-unknown-unknown >/dev/null 2>&1
export RUSTFLAGS="--remap-path-prefix=/src=/src --remap-path-prefix=/usr/local/cargo=/cargo"
cargo build -q -p ceg-wasm --profile wasm --target wasm32-unknown-unknown --no-default-features --features "$FEATURE"'
if [[ "${CEG_WASM_NATIVE:-}" == "1" ]]; then
  export CARGO_TARGET_DIR=target
  FEATURE="$feature" bash -c "${build/rustup target add wasm32-unknown-unknown >\/dev\/null 2>&1/}"
  src="target/wasm32-unknown-unknown/wasm/ceg_wasm.wasm"
else
  docker run --rm --platform linux/amd64 -e FEATURE="$feature" -e CARGO_TARGET_DIR=/src/target/repro-amd64 \
    -v "$PWD":/src -v ceg-cargo-registry:/usr/local/cargo/registry -w /src \
    "$image" bash -c "$build && chown -R $(id -u):$(id -g) /src/target/repro-amd64"
  src="target/repro-amd64/wasm32-unknown-unknown/wasm/ceg_wasm.wasm"
fi
for dest in "$@"; do
  mkdir -p "$(dirname "$dest")"
  cp "$src" "$dest"
  echo "$dest $(wc -c <"$dest" | tr -d ' ') bytes $(shasum -a 256 "$dest" | cut -c1-16)"
done
