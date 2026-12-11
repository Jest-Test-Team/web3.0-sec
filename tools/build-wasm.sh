#!/usr/bin/env bash
# Build one product's WASM module and copy it to each destination.
# usage: tools/build-wasm.sh <feature> <dest.wasm>...
set -euo pipefail
feature="$1"; shift
export RUSTFLAGS="--remap-path-prefix=$PWD=/src --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=$(rustc --print sysroot)=/rustc"
cargo build -q -p ceg-wasm --profile wasm --target wasm32-unknown-unknown --no-default-features --features "$feature"
src="target/wasm32-unknown-unknown/wasm/ceg_wasm.wasm"
for dest in "$@"; do
  mkdir -p "$(dirname "$dest")"
  cp "$src" "$dest"
  echo "$dest $(wc -c <"$dest" | tr -d ' ') bytes"
done
