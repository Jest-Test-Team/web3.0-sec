#!/usr/bin/env bash
# Rebuild every product WASM module listed in tools/wasm-modules.txt ("<feature> <dest>..." per line),
# then refresh vendored hosts. Used by CI to prove committed .wasm files match the source.
set -euo pipefail
cd "$(dirname "$0")/.."
while read -r feature dests; do
  [[ -z "$feature" || "$feature" == \#* ]] && continue
  # shellcheck disable=SC2086
  tools/build-wasm.sh "$feature" $dests
done < tools/wasm-modules.txt
node tools/vendor-wasm-host.ts
