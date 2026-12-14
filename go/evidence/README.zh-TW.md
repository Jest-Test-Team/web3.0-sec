[English](README.md) | **繁體中文**

# go/evidence

ChainEvidence Guard **可驗證證據引擎**（N1）的 Go 綁定。此套件可建立、簽署、加入監管事件、驗證與匯出 `ceg-evidence/1` 證據包。

共識編碼、Merkle-Patricia 證明與驗證全部在內嵌的 Rust 核心（`evidence.wasm`）中透過 [wazero](https://wazero.io) 執行，也就是
純 Go、不需要 cgo。它與 Rust `ceg-evidence` CLI 及 npm 套件背後是同一套程式碼，所以用某一種語言建立的證據包，在其他語言中的
驗證結果完全相同。

```bash
go get github.com/Jest-Test-Team/web3.0-sec/go/evidence
```

## 快速開始（10 分鐘）

```go
eng, _ := evidence.New(ctx)
rpc := evidence.NewRPC("http://127.0.0.1:8545")
in, _ := evidence.Collect(ctx, rpc, evidence.CollectRequest{
    Case: evidence.Case{CaseID: "CASE-1", Title: "Drain"}, Actor: "Analyst", Txs: []string{txHash}, Accounts: []string{addr},
})
bundle, _ := eng.Build(ctx, in)                 // 依區塊頭重新檢查每個證明
bundle, _ = eng.Sign(ctx, bundle, key, "Analyst")
anchor, _ := evidence.AnchorFrom(ctx, []*evidence.RPC{rpcA, rpcB}, chainID, blockNumber)
report, _ := eng.Verify(ctx, evidence.VerifyInput{Bundle: bundle, Anchors: []evidence.Anchor{anchor}, TrustKeys: []evidence.KeyFile{pub}, RequireAnchor: true})
```

要對本機 anvil（`make infra-up`）試用，執行 `go run ./examples/verify -tx 0x...`。

收集器在來源出處中只記錄 RPC 的**主機名稱**，絕不記錄路徑或憑證，因為 API 金鑰常放在 RPC URL 中。

## 測試

- `go test ./...` 以擷取的 anvil fixture 離線執行。
- `go test -tags integration ./...` 需要 anvil。
