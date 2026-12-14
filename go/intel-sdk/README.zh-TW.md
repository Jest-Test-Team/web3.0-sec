[English](README.md) | **繁體中文**

# crypto-intel-sdk（Go）

廠商中立的 Go 加密情資 SDK。它以單一介面涵蓋多個情資來源，並內建 **API Credit Guard**，避免 AI 代理與自動化流程燒光 API 額度。

```go
client := intel.New(providers, intel.WithGuard(intel.NewGuard(intel.GuardConfig{Budget: 1000, DefaultCost: 5})))
risk, err := client.RiskScore(ctx, cegtypes.Address{Chain: "ethereum", Address: "0x..."})
```

## 操作
`RiskScore`、`Labels`、`Sanctions`、`FundFlow`、`Behavior`。每個結果都帶有 `SourceProvenance`：供應者、方法、請求 ID、擷取時間、
回應的 SHA-256 與額度，因此結果可以直接放進可驗證的證據包。

## 供應者

| 供應者 | 套件 | 操作 | 需求 |
|---|---|---|---|
| Mock（合成資料集） | `providers/mock` | 全部 | 無 |
| OFAC SDN 名單 | `providers/ofac` | 制裁 | 檔案或下載 |
| BCS Intelligence API（**非官方**） | `providers/bcs` | 全部 | `BCS_API_KEY` |
| EVM JSON-RPC（ERC-20 日誌） | `providers/evm` | 資金流向 | RPC URL |
| Esplora（比特幣） | `providers/esplora` | 資金流向 | Esplora URL |
| TronGrid（TRC-20） | `providers/trongrid` | 資金流向 | 可選的金鑰 |
| 任何 CEG Intelligence API | `providers/ceghttp` | 全部 | 伺服器 URL |

> `bcs` 供應者為非官方實作，與 BlockChain Security 無任何隸屬或背書關係，依該廠商的公開 API 文件撰寫。

## API Credit Guard
- **每個時間窗的預算：** 預留是原子性的，並行的代理絕不會超支。失敗的呼叫會退還額度，因為供應者只對成功的呼叫計費。
- **Single-flight：** 進行中的相同查詢合併為一次上游呼叫。
- **TTL 快取**，以（供應者、操作、地址、查詢）為鍵。
- `Usage()` 回報已花費、已預留、呼叫數、快取命中、去重呼叫與拒絕次數。

## 10 分鐘快速開始
```sh
go run ./examples/quickstart          # 離線，不需 API 金鑰
go run ./cmd/intel-mock -addr :8080   # 模擬 REST 伺服器；規格在 /openapi.yaml（compose：localhost:18090）
curl localhost:8080/v1/addresses/ethereum/<address>/risk
```

以 `setup.FromEnv()` 從環境變數設定，例如 `CEG_INTEL_PROVIDERS=bcs,ofac BCS_API_KEY=... CEG_INTEL_BUDGET=500`。

## REST API
`server.New` 提供 [`server/openapi.yaml`](server/openapi.yaml) 中定義的廠商中立 API，由 `intel-mock` 與 ChainEvidence Guard
情資閘道使用。
