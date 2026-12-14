[English](architecture.md) | **繁體中文**

# 架構

## 一個核心，多種綁定

```
crates/（Rust，資安關鍵核心）
   │  serde + schemars 型別（ceg-types）──► schemas/common/*.schema.json ──► TS 型別（自動產生）
   │                                         schemas/fixtures/*.json     ──► Go 一致性測試
   └─ ceg-wasm（每個產品一個 feature）──► <產品>.wasm（JSON ABI：ceg_alloc / ceg_free / ceg_call）
                                              │
                    ┌─────────────────────────┴──────────────────────────┐
          Node：packages/wasm-host（vendored，            Go：go/wasmhost（wazero，
          wasm 以 base64 內嵌，0 個執行期相依）              純 Go，不需 cgo）
```

- **Rust** 負責各處必須完全一致的邏輯：證據雜湊與驗證、意圖驗證、簽章（傳統演算法 + ML-DSA）、政策評估、評測計分、解析器。
- **Go** 負責長時間執行的服務與代理程式：閘道、收集器、監控、混沌測試、執行環境證明。
- **TypeScript** 負責 SDK、MCP 伺服器、n8n 節點與 VS Code 擴充套件。

### WASM ABI
見 [`crates/ceg-wasm-abi/README.zh-TW.md`](../crates/ceg-wasm-abi/README.zh-TW.md)。每個產品的 `.wasm` 都是由
`tools/build-wasm.sh` 以該產品的 feature 建置的 `crates/ceg-wasm`。Go 套件會把 `.wasm` 與程式碼一起提交，讓 `go get` 可以運作；
CI 會重新建置並比對差異。

### 程式碼產生與漂移檢查
`pnpm codegen` 重新產生 schema、fixture 與 TS 型別。`node tools/vendor-wasm-host.ts --check` 驗證 vendored host 與內嵌模組。
任何漂移都會讓 CI 失敗。

## 產品與整合式堆疊
每個產品都可以獨立建置與發布。ChainEvidence Guard（位於 `go/ceg` 的 `ceg` CLI，以及位於 `infro/`、以單一 Caddy 閘道為入口的
自行架設平台）把相同的套件組合在一起，絕不分支（fork）它們。見 [`infro/README.zh-TW.md`](../infro/README.zh-TW.md)。
