**English** | [繁體中文](README.zh-TW.md)

# go/evidence

Go bindings for the ChainEvidence Guard **Verifiable Evidence Engine** (N1). The package lets you build, sign, add custody events to, verify and export `ceg-evidence/1` bundles.

Consensus encoding, Merkle-Patricia proofs and verification all run in the embedded Rust core (`evidence.wasm`) through [wazero](https://wazero.io). That means pure Go and no cgo. It is the same code behind the Rust `ceg-evidence` CLI and the npm package, so a bundle built in one language verifies the same way in the others.

```bash
go get github.com/Jest-Test-Team/web3.0-sec/go/evidence
```

## Quickstart (10 minutes)

```go
eng, _ := evidence.New(ctx)
rpc := evidence.NewRPC("http://127.0.0.1:8545")
in, _ := evidence.Collect(ctx, rpc, evidence.CollectRequest{
    Case: evidence.Case{CaseID: "CASE-1", Title: "Drain"}, Actor: "Analyst", Txs: []string{txHash}, Accounts: []string{addr},
})
bundle, _ := eng.Build(ctx, in)                 // re-checks every proof against the headers
bundle, _ = eng.Sign(ctx, bundle, key, "Analyst")
anchor, _ := evidence.AnchorFrom(ctx, []*evidence.RPC{rpcA, rpcB}, chainID, blockNumber)
report, _ := eng.Verify(ctx, evidence.VerifyInput{Bundle: bundle, Anchors: []evidence.Anchor{anchor}, TrustKeys: []evidence.KeyFile{pub}, RequireAnchor: true})
```

To try it against local anvil (`make infra-up`), run `go run ./examples/verify -tx 0x...`.

The collector records only the RPC **hostname** in provenance, never the path or credentials, because API keys often sit in RPC URLs.

## Tests

- `go test ./...` runs offline against a captured anvil fixture.
- `go test -tags integration ./...` needs anvil.
