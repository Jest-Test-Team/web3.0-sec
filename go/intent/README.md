**English** | [繁體中文](README.zh-TW.md)

# go/intent

Go bindings for the ChainEvidence Guard **Transaction Intent Verifier** (H2):
- EIP-712 hashing
- ERC-7730 clear-signing rendering and lint
- calldata decoding
- proxy resolution
- simulation analysis
- intent comparison
- signed approvals bound to the payload hash

Everything runs in the embedded Rust core (`intent.wasm`) through [wazero](https://wazero.io), so it is pure Go with no cgo. The proxy and simulation steps are planned by the core and executed by any `Caller` (one JSON-RPC method), so you can plug in your own client, rate limiting or caching.

```bash
go get github.com/Jest-Test-Team/web3.0-sec/go/intent
go install github.com/Jest-Test-Team/web3.0-sec/go/intent/cmd/intent-verifier@latest
```

## Quickstart (10 minutes)

```go
v, _ := intent.New(ctx)
defer v.Close(ctx)
chain, dec := uint64(1), uint32(6)
req := intent.Request{
    Intent:  intent.Intent{Action: "transfer", ChainID: &chain, Token: usdc, Decimals: &dec, Amount: "100", Recipient: bob},
    Payload: json.RawMessage(`{"tx": {"chainId": 1, "to": "` + usdc + `", "data": "` + calldata + `"}}`),
}
verdict, _ := v.VerifyOnline(ctx, intent.NewRPC(rpcURL), req)   // resolves proxies + simulates, then verifies
if verdict.Decision != intent.Approved {
    log.Fatalf("do not sign: %v", verdict.Codes())
}
approval, _ := v.Bind(ctx, intent.ApprovalInput{Request: req, Key: approverKey, Now: uint64(time.Now().Unix()), TTL: 300})
// later, at the signer: v.CheckBinding(ctx, intent.CheckInput{Approval: approval, Payload: payload, Trust: trust, Now: now})
```

The CLI is `intent-verifier`, also available as `ceg intent`:

```bash
intent-verifier verify examples/transfer-request.json -descriptor testdata/erc20-descriptor.json
intent-verifier verify examples/swapped-recipient-request.json        # exit 3, RECIPIENT_MISMATCH
intent-verifier verify -rpc http://127.0.0.1:8545 request.json
intent-verifier approve -key approver.json -o approval.json request.json
intent-verifier check -approval approval.json -payload payload.json -trust approver.pub.json
intent-verifier lint -strict descriptor.json
intent-verifier proxy -rpc $CEG_EVM_RPC_URL 0x…
```

Reason codes and limits are documented in the [crate README](../../crates/intent-verifier/README.md).

## Tests

- `go test ./...`
- With anvil (`make infra-up`): `CEG_IT=1 go test -tags integration ./...`
