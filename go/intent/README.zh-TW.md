[English](README.md) | **繁體中文**

# go/intent

ChainEvidence Guard **交易意圖驗證器**（H2）的 Go 綁定：
- EIP-712 雜湊
- ERC-7730 清晰簽署（clear-signing）渲染與 lint
- calldata 解碼
- 代理合約解析
- 模擬分析
- 意圖比對
- 綁定 payload 雜湊的已簽署核准

所有功能都在內嵌的 Rust 核心（`intent.wasm`）中透過 [wazero](https://wazero.io) 執行，因此是純 Go、不需要 cgo。代理合約解析與
模擬步驟由核心規劃，再由任何 `Caller`（單一 JSON-RPC 方法）執行，所以你可以接上自己的用戶端、速率限制或快取。

```bash
go get github.com/Jest-Test-Team/web3.0-sec/go/intent
go install github.com/Jest-Test-Team/web3.0-sec/go/intent/cmd/intent-verifier@latest
```

## 快速開始（10 分鐘）

```go
v, _ := intent.New(ctx)
defer v.Close(ctx)
chain, dec := uint64(1), uint32(6)
req := intent.Request{
    Intent:  intent.Intent{Action: "transfer", ChainID: &chain, Token: usdc, Decimals: &dec, Amount: "100", Recipient: bob},
    Payload: json.RawMessage(`{"tx": {"chainId": 1, "to": "` + usdc + `", "data": "` + calldata + `"}}`),
}
verdict, _ := v.VerifyOnline(ctx, intent.NewRPC(rpcURL), req)   // 解析代理合約並模擬，再進行驗證
if verdict.Decision != intent.Approved {
    log.Fatalf("do not sign: %v", verdict.Codes())
}
approval, _ := v.Bind(ctx, intent.ApprovalInput{Request: req, Key: approverKey, Now: uint64(time.Now().Unix()), TTL: 300})
// 之後在簽署端：v.CheckBinding(ctx, intent.CheckInput{Approval: approval, Payload: payload, Trust: trust, Now: now})
```

CLI 為 `intent-verifier`，也可用 `ceg intent`：

```bash
intent-verifier verify examples/transfer-request.json -descriptor testdata/erc20-descriptor.json
intent-verifier verify examples/swapped-recipient-request.json        # exit 3，RECIPIENT_MISMATCH
intent-verifier verify -rpc http://127.0.0.1:8545 request.json
intent-verifier approve -key approver.json -o approval.json request.json
intent-verifier check -approval approval.json -payload payload.json -trust approver.pub.json
intent-verifier lint -strict descriptor.json
intent-verifier proxy -rpc $CEG_EVM_RPC_URL 0x…
```

原因代碼與限制記載於 [crate README](../../crates/intent-verifier/README.zh-TW.md)。

## 測試

- `go test ./...`
- 搭配 anvil（`make infra-up`）：`CEG_IT=1 go test -tags integration ./...`
