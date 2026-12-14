#!/usr/bin/env bash
# Runs every command inside <!-- cli-check:begin --> … <!-- cli-check:end --> blocks of the given
# Markdown files (default: README.md README.zh-TW.md) and checks its exit status: a trailing
# comment containing "exit N" expects N, "non-zero exit" / 非零 expects any failure, otherwise 0.
# Commands run in a scratch directory whose top-level folders link to this repository, so they
# can read the examples without writing into the checkout. Builds ceg from go/ceg first.
set -uo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
files=("$@"); (( ${#files[@]} )) || files=("$repo/README.md" "$repo/README.zh-TW.md")
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
(cd "$repo" && go build -o "$work/.bin/ceg" ./go/ceg) || { echo "build failed"; exit 1; }
for d in "$repo"/*/; do ln -s "${d%/}" "$work/$(basename "$d")"; done
ln -s "$repo/README.md" "$work/README.md"
export PATH="$work/.bin:$PATH"
failures=0 total=0
for f in "${files[@]}"; do
  [[ -f $f ]] || { echo "missing $f"; failures=$((failures + 1)); continue; }
  run="$work/run-$(basename "$f")"; rm -rf "$run"; mkdir "$run"
  for d in "$repo"/*/; do ln -s "${d%/}" "$run/$(basename "$d")"; done
  ln -s "$repo/README.md" "$run/README.md"
  in=0
  while IFS= read -r line; do
    case $line in
      '<!-- cli-check:begin -->') in=1; continue ;;
      '<!-- cli-check:end -->') in=0; continue ;;
    esac
    (( in )) || continue
    [[ $line == '```'* || -z ${line// } || $line == '#'* ]] && continue
    expect=0
    if [[ $line =~ exit[[:space:]]+([0-9]+) ]]; then expect=${BASH_REMATCH[1]}
    elif [[ $line =~ (non-zero[[:space:]]exit|非零) ]]; then expect=nonzero; fi
    total=$((total + 1))
    (cd "$run" && bash -c "$line" >"$work/out" 2>&1); rc=$?
    if [[ $expect == nonzero && $rc -ne 0 ]] || [[ $expect == "$rc" ]]; then
      printf 'ok   %-3s %s\n' "$rc" "${line:0:110}"
    else
      printf 'FAIL %-3s (want %s) %s\n' "$rc" "$expect" "${line:0:110}"; sed 's/^/       /' "$work/out" | head -5
      failures=$((failures + 1))
    fi
  done < "$f"
done
echo "$total commands, $failures failed"
(( failures == 0 ))
