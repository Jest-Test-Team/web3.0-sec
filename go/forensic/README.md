**English** | [繁體中文](README.zh-TW.md)

# forensic: hardened forensic parsers for Go (N7)

This is the Go SDK and CLI for [`ceg-forensic`](../../crates/forensic-parsers). It decodes RLP, EVM transactions,
ABI calldata and Bitcoin transactions with the Rust parsers, which are compiled to WASM, embedded and run through
wazero. It needs no cgo, and it is byte-for-byte the same as the `ceg-parse` binary.

```sh
go install github.com/Jest-Test-Team/web3.0-sec/go/forensic/cmd/forensic@latest
forensic evm-tx 0x02f8…            # or: ceg parse evm-tx 0x02f8…
forensic abi -sig 'approve(address,uint256)' @calldata.hex
forensic btc-tx -network testnet -raw @tx.bin
```

```go
p, _ := forensic.New(ctx)
defer p.Close(ctx)
res, _ := p.EVMTx(ctx, raw, &forensic.Limits{MaxInput: 256 << 10})
if !res.Valid {
    log.Printf("rejected %s at byte %d", res.Error.Code, res.Error.Offset)
}
```

A rejection is a normal result (`Valid == false` with a coded `ParseError`), not a Go error, because a
malformed input is itself a finding. Exit codes: `0` parsed, `1` rejected, `2` usage.
