#!/usr/bin/env bash
# Runs a `go` command (default: `mod tidy`) in a module with the workspace off, so go.mod/go.sum
# are correct for standalone consumers. Sibling monorepo modules are mapped to local paths for
# the duration of the command and the replaces are dropped again afterwards.
#   tools/go-mod-standalone.sh go/ceg                       # go mod tidy
#   tools/go-mod-standalone.sh go/ceg get golang.org/x/crypto@v0.61.0
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
dir="$root/$1"; shift
[ $# -gt 0 ] || set -- mod tidy
prefix="github.com/Jest-Test-Team/web3.0-sec/"
self="$(cd "$dir" && GOWORK=off go list -m)"
cd "$dir"
rel="$(python3 -c 'import os,sys; print(os.path.relpath(sys.argv[1], sys.argv[2]))' "$root" "$dir")"
# Every workspace module, so transitive sibling requirements resolve too.
mods="$(cd "$root" && go work edit -json | python3 -c 'import json,sys; [print(u["DiskPath"]) for u in json.load(sys.stdin)["Use"]]' |
  while read -r d; do (cd "$root/$d" && GOWORK=off go list -m); done | sort -u | grep -vx "$self" || true)"
cleanup() { for m in $mods; do GOWORK=off go mod edit -dropreplace "$m"; done; }
trap cleanup EXIT
for m in $mods; do GOWORK=off go mod edit -replace "$m=$rel/${m#"$prefix"}"; done
GOWORK=off go "$@"
[ "$1" = "mod" ] || GOWORK=off go mod tidy
