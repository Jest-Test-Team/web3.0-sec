[English](README.md) | **繁體中文**

# forensic：Go 版強化鑑識解析器（N7）

這是 [`ceg-forensic`](../../crates/forensic-parsers) 的 Go SDK 與 CLI。它以 Rust 解析器解碼 RLP、EVM 交易、ABI calldata 與
比特幣交易；解析器編譯為 WASM、內嵌並透過 wazero 執行。不需要 cgo，結果與 `ceg-parse` 執行檔逐位元組相同。

```sh
go install github.com/Jest-Test-Team/web3.0-sec/go/forensic/cmd/forensic@latest
forensic evm-tx 0x02f8…            # 或：ceg parse evm-tx 0x02f8…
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

拒絕是正常結果（`Valid == false` 並附帶有代碼的 `ParseError`），而不是 Go 錯誤，因為格式錯誤的輸入本身就是一項發現。
結束代碼：`0` 已解析、`1` 已拒絕、`2` 用法錯誤。
