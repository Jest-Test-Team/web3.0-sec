[English](n2-invest-eval.md) | **繁體中文**

# N2 crypto-invest-eval：發布與上架檢查清單

本文件追蹤 N2 的每個發布管道。每個首次發布都要經維護者核准後才會發布。發布工作流程為 `.github/workflows/release-invest-eval.yml`，
預設為演練，並使用附 provenance 的 OIDC 受信任發布，因此不儲存任何 token。

## 套件

| 管道 | 名稱 | 狀態 |
|---|---|---|
| npm（函式庫、CLI、MCP 世界伺服器） | `crypto-invest-eval` | 就緒。名稱可用。`npm pack` 產生 37 個檔案、約 549 kB。沒有執行期相依或安裝腳本。選用 peer 為 `@anthropic-ai/sdk`。 |
| npm（n8n 社群節點） | `n8n-nodes-crypto-invest-eval` | 就緒。名稱可用。嚴格的 `n8n-node lint` 零發現通過，已在 n8n 2.50.9 端對端執行。 |
| crates.io | `crypto-invest-eval`（需要 `ceg-jcs`） | 就緒。`cargo publish --dry-run --workspace` 通過。 |
| Go | `github.com/Jest-Test-Team/web3.0-sec/go/invest-eval` 與 `/go/invest-eval/anthropic` | 程式碼就緒。以標籤發布（`go/invest-eval/v0.1.0`）。見下方的 Go 風險。 |

## NCNodes

- [x] 名稱以 `n8n-nodes-` 開頭。
- [x] `keywords` 包含 `n8n-community-node-package`。
- [x] `package.json` 的 `n8n` 區塊列出 `dist/nodes/CryptoInvestEval/CryptoInvestEval.node.js`。
- [ ] 發布到 npm。NCNodes 會自動依關鍵字索引 npm，沒有需要提交的表單。

## WorkflowNodes

WorkflowNodes 同樣依社群節點關鍵字索引 npm，並讀取已發布的節點程式碼來列出各節點的資源與操作。

- [x] `resource` 與 `operation` 是附 `action` 標籤的靜態 `options` 清單。有測試檢查這點，讓 WorkflowNodes 能列出全部 5 個資源與 11 個操作。
- [x] codex 檔（`CryptoInvestEval.node.json`）的類別為 `AI`、`Analytics` 與 `Development`，AI 子類別為 `Root Nodes` 與 `Evaluation`。
- [x] 儲存庫包含可匯入的範例工作流程（`examples/baseline-report.workflow.json`）。
- [ ] 發布後，確認套件頁面有顯示各操作。

## n8n 驗證社群節點（n8n Cloud 應用程式內安裝）

- [x] 零執行期相依：WASM 核心已內嵌，`n8n-workflow` 只是 peer。
- [x] 沒有憑證、沒有網路呼叫，也不使用 `fs`、`process.env` 或子程序。嚴格的 cloud lint 設定會強制執行。
- [x] 授權為驗證所要求的 MIT；monorepo 其餘部分為 Apache-2.0。
- [x] 套件從 GitHub Actions 以 `--provenance` 發布（n8n 自 2026 年 5 月起要求）。
- [ ] **將 `author.email` 設為有人監看的信箱。** 只要它還是 `*.invalid`，`scripts/prepublish-check.mjs` 就會阻擋發布。
- [ ] 對已發布的版本執行 `npx @n8n/scan-community-package n8n-nodes-crypto-invest-eval`。
- [ ] 在 n8n Creator Portal 提交套件。

## socket.dev

- [x] 沒有安裝腳本；若有人加入，工作流程會失敗。
- [x] 沒有執行期相依。Anthropic SDK 是選用 peer，只在使用其轉接器時載入。
- [x] 已設定 `repository`、`license`、`homepage` 與 `bugs`，並以 provenance 發布。
- [x] n8n 節點不存取網路、檔案系統或 shell。函式庫的 CLI 只讀寫使用者指定的檔案；chat-completions 與 HTTP 轉接器只對使用者設定的 URL 發出網路呼叫。
- [ ] **可能的警示：「高熵字串／混淆程式碼」。** WASM 核心以 base64（約 780 kB）內嵌，讓套件零相依且能在瀏覽器執行。若 Socket 標記它，
  一種修正方式是把 `module.wasm` 以檔案提供，並在 Node 中用 `fs` 載入；但 n8n 節點不能這樣做，因為 cloud lint 禁止 `fs`。請在首次發布後確認分數。

## 首次發布前需解決的風險

1. **儲存庫使用 SHA-256 物件。**
   - Go：`proxy.golang.org` 與 `go get` 以 git 取得模組。若它們無法 clone SHA-256 儲存庫，Go 使用者就無法安裝模組。打標籤後以
     `GOPROXY=direct go get …@v0.1.0` 測試。
   - 若失敗，備案是為 Go 模組建立 SHA-1 鏡像儲存庫；建立該儲存庫需要核准。
   - Marketplace 的 GitHub Actions 鏡像（階段 7）也有同樣的問題。
2. **SHA-256 儲存庫上的 provenance。** npm provenance（Sigstore／SLSA）會記錄 `github.sha`。請在第一次演練時確認 npm 接受 64 個十六進位字元的 commit 摘要。
3. **受信任發布者。** 第一次正式執行前，請在 npmjs.com 與 crates.io 設定受信任發布者，並在 GitHub 設定 `release` 環境。
