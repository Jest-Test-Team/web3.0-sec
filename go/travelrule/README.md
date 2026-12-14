**English** | [繁體中文](README.zh-TW.md)

# travelrule: Travel Rule Policy Engine for Go

This is the Go SDK, HTTP decision service and CLI for the ChainEvidence Guard Travel Rule Policy Engine (H8). The rules run in the Rust core (`crates/policy-engine`), which is compiled to WASM, embedded, and run through wazero. That means one implementation, no cgo, and byte-identical decisions across Rust, Go and the service.

It provides:
- IVMS101 validation and redaction;
- jurisdiction thresholds and data requirements;
- unhosted-wallet and sunrise handling;
- pre-transaction `allow` / `review` / `hold` / `reject` decisions;
- versioned, signable policy bundles, with lint, diff and selection by date;
- a PII-free, hash-chained, signable JSONL audit log.

> **Not legal advice.** The built-in baseline policy is illustrative. Review it with counsel before production use.

## 10-minute quickstart

```sh
go install github.com/Jest-Test-Team/web3.0-sec/go/travelrule/cmd/travelrule@latest

travelrule validate -complete -today 2026-12-10 examples/ivms101-complete.json
travelrule decide examples/transfer-eu-hosted.json            # ALLOW, exit 0
travelrule decide examples/transfer-unhosted-unverified.json  # HOLD, exit 3
travelrule decide -audit audit.jsonl examples/transfer-sanctioned.json   # REJECT, exit 4
travelrule audit-verify audit.jsonl
```

All of these also work as `ceg travelrule …`.

## Service

```sh
export CEG_TRAVELRULE_TOKENS="$(openssl rand -hex 24)"
travelrule serve -config examples/service.json
curl -s -H "Authorization: Bearer $CEG_TRAVELRULE_TOKENS" \
  --data-binary @examples/transfer-eu-hosted.json http://127.0.0.1:8088/v1/decide
```

| Endpoint | |
|---|---|
| `POST /v1/decide` | Picks the policy in effect at `at`, decides, and appends to the audit log. Returns `409` if no policy is in effect. |
| `POST /v1/ivms101/validate` | `{"payload": …, "options": {…}}` |
| `POST /v1/ivms101/redact` | Hashes every string |
| `GET /v1/policy?at=…`, `GET /v1/policies` | The policy in effect, and every loaded policy |
| `POST /v1/policies/reload` | Atomic reload. On any error the old set stays. |
| `GET /v1/audit?from=N`, `GET /v1/audit/verify` | The audit trail |
| `GET /healthz` | |

Security defaults:
- Bearer tokens come only from the environment variable that `tokens_env` names.
- Without tokens, the service refuses any listen address that is not loopback.
- With `policy_trust` set, every policy must carry a valid signature from those keys. Unsigned or tampered bundles are refused at load time.
- Request bodies are never logged.
- On startup, the service refuses an audit log whose chain is broken.

## SDK

```go
e, _ := travelrule.New(ctx)
defer e.Close(ctx)
policy, _ := e.Baseline(ctx)
d, err := e.Decide(ctx, policy, travelrule.Transfer{ /* … */ }, nil)
if d.Decision != travelrule.Allow { /* stop the withdrawal */ }
```

## Tests

`go test -race ./...` runs the unit tests. `go test -tags integration ./service/` adds a test that serves over a real TCP socket.

License: Apache-2.0
