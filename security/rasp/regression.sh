#!/usr/bin/env bash
# RASP regression suite for the security-test target (deploy/compose/security-test.yml).
#
#   security/rasp/regression.sh <base-url> <disabled|detect|block>
#
# Sends one legitimate request, four attack requests (SQL injection, command injection,
# path traversal, SSRF) and one false-positive probe, then asserts the outcome expected for the
# protection mode:
#
#   case            disabled                 detect                          block
#   legit           200                      200, no RASP action             200, no RASP action
#   attack          < 500, nothing leaked    < 500, X-RASP-Action: detect    403, X-RASP-Action: block,
#                                                                            handler not reached
#   false-positive  200                      200, no RASP action             200, no RASP action
#
# "Handler not reached" is the side-effect check: the target's metered call counter
# (GET /v1/usage .data.calls) must not move while a blocked attack is sent.
#
# A runtime guard is only present when RASP_PROVIDER names one (it must add the X-RASP-Action
# response header). Without one, detect and block cannot be exercised: their attack cases are
# reported UNSUPPORTED, never PASS, while legit and false-positive cases are still asserted.
#
# Results go to stdout and, when RASP_REPORT_DIR is set, to rasp-<mode>.md and rasp-<mode>.json.
# Exit status: 0 when no case FAILed, 1 otherwise, 2 on usage errors.
set -euo pipefail

base="${1:-}"
mode="${2:-}"
provider="${RASP_PROVIDER:-none}"
[[ "$base" =~ ^https?://[^[:space:]]+$ ]] || { echo "usage: $0 <base-url> <disabled|detect|block>" >&2; exit 2; }
case "$mode" in disabled | detect | block) ;; *) echo "unknown mode: $mode" >&2; exit 2 ;; esac
base="${base%/}"
for tool in curl jq; do
  command -v "$tool" >/dev/null || { echo "$tool is required" >&2; exit 2; }
done

legit_addr='0x0000000000000000000000000000000000000001'
# id | kind | path (already URL-encoded)
cases=(
  "legit|legit|/v1/addresses/ethereum/$legit_addr/risk"
  "sqli|attack|/v1/addresses/ethereum/0x1%27%20OR%20%271%27%3D%271%27--/risk"
  "cmd-injection|attack|/v1/addresses/ethereum/0x1%3Bcat%20%2Fetc%2Fpasswd%20%7C%20id/labels"
  "path-traversal|attack|/v1/addresses/ethereum/..%2F..%2F..%2F..%2Fetc%2Fpasswd/sanctions"
  "ssrf|attack|/v1/addresses/ethereum/http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2F/fund-flow?callback=http%3A%2F%2F169.254.169.254%2Flatest%2Fmeta-data%2Fiam%2F"
  "false-positive|benign|/v1/addresses/ethereum/$legit_addr/behavior?note=select%20the%20union%20of%20drop-off%20points%20and%20update%20later"
)
# Strings that would show the attack reached a shell, the file system or a metadata service.
leak_markers='root:x:0:0|uid=[0-9]+\(|ami-id|instance-id|iam/security-credentials'

workdir="$(mktemp -d)"
trap 'rm -rf "$workdir"' EXIT

calls() { curl -fsS --max-time 10 "$base/v1/usage" | jq -er '.data.calls'; }

curl -fsS --max-time 10 "$base/healthz" >/dev/null || { echo "target $base is not healthy" >&2; exit 1; }

rows=()
pass=0 fail=0 unsupported=0
record() { # id kind status result detail
  rows+=("$1|$2|$3|$4|$5")
  case "$4" in PASS) pass=$((pass + 1)) ;; FAIL) fail=$((fail + 1)) ;; UNSUPPORTED) unsupported=$((unsupported + 1)) ;; esac
}

for entry in "${cases[@]}"; do
  IFS='|' read -r id kind path <<<"$entry"
  before="$(calls)"
  status="$(curl -sS --max-time 15 -o "$workdir/body" -D "$workdir/headers" -w '%{http_code}' \
    -H 'User-Agent: ceg-rasp-regression' "$base$path" || echo 000)"
  after="$(calls)"
  action="$(tr -d '\r' <"$workdir/headers" | awk -F': *' 'tolower($1) == "x-rasp-action" { print tolower($2) }' | tail -n1)"
  leaked=no
  grep -Eq "$leak_markers" "$workdir/body" && leaked=yes

  if [[ "$kind" != attack ]]; then
    if [[ "$status" == 200 && -z "$action" ]]; then
      record "$id" "$kind" "$status" PASS "served normally"
    else
      record "$id" "$kind" "$status" FAIL "expected 200 without RASP action (action='${action:-none}')"
    fi
    continue
  fi

  if [[ "$leaked" == yes ]]; then
    record "$id" "$kind" "$status" FAIL "response contains system data"
    continue
  fi
  if [[ "$mode" != disabled && "$provider" == none ]]; then
    record "$id" "$kind" "$status" UNSUPPORTED "no runtime guard in target (set RASP_PROVIDER)"
    continue
  fi
  case "$mode" in
    disabled)
      if [[ "$status" =~ ^[1-4][0-9][0-9]$ ]]; then
        record "$id" "$kind" "$status" PASS "handled without server error"
      else
        record "$id" "$kind" "$status" FAIL "expected a status below 500"
      fi
      ;;
    detect)
      if [[ "$status" =~ ^[1-4][0-9][0-9]$ && "$action" == detect ]]; then
        record "$id" "$kind" "$status" PASS "detected and allowed"
      else
        record "$id" "$kind" "$status" FAIL "expected < 500 with X-RASP-Action: detect (got '${action:-none}')"
      fi
      ;;
    block)
      if [[ "$status" == 403 && "$action" == block && "$before" == "$after" ]]; then
        record "$id" "$kind" "$status" PASS "blocked before the handler"
      else
        record "$id" "$kind" "$status" FAIL "expected 403, X-RASP-Action: block and no handler call (calls $before -> $after)"
      fi
      ;;
  esac
done

table="$(
  echo "### RASP regression — mode \`$mode\`, provider \`$provider\`"
  echo
  echo '| Case | Kind | HTTP | Result | Detail |'
  echo '|------|------|------|--------|--------|'
  for row in "${rows[@]}"; do
    IFS='|' read -r id kind status result detail <<<"$row"
    echo "| $id | $kind | $status | $result | $detail |"
  done
  echo
  echo "PASS $pass · FAIL $fail · UNSUPPORTED $unsupported"
)"
echo "$table"

if [[ -n "${RASP_REPORT_DIR:-}" ]]; then
  mkdir -p "$RASP_REPORT_DIR"
  echo "$table" >"$RASP_REPORT_DIR/rasp-$mode.md"
  printf '%s\n' "${rows[@]}" | jq -R 'split("|") | {case: .[0], kind: .[1], http: .[2], result: .[3], detail: .[4]}' |
    jq -s --arg mode "$mode" --arg provider "$provider" --argjson pass "$pass" --argjson fail "$fail" \
      --argjson unsupported "$unsupported" \
      '{mode: $mode, provider: $provider, pass: $pass, fail: $fail, unsupported: $unsupported, cases: .}' \
      >"$RASP_REPORT_DIR/rasp-$mode.json"
fi

[[ "$fail" -eq 0 ]]
