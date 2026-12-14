[English](README.md) | **繁體中文**

# n8n-nodes-crypto-intel

提供**加密情資**的 [n8n](https://n8n.io) 社群節點：地址風險、標籤、制裁篩查、資金流向與行為。另有一步完成的 **Screen** 操作，
可為 KYT 與合規工作流程回傳 `allow`／`review`／`block` 決策。

它是 [ChainEvidence Guard](../../README.zh-TW.md) 的一部分，執行與 [`crypto-intel-sdk`](../sdk-typescript) 相同的程式碼（建置時
vendor 進來），因此套件**沒有執行期相依**。每個 HTTP 呼叫都經過 n8n 自己的請求輔助函式，所以 proxy、TLS 設定與憑證注入都照常
運作。此節點可作為 AI Agent 工具使用。

## 安裝

在 n8n 中：**Settings → Community Nodes → Install**，輸入 `n8n-nodes-crypto-intel`。自行架設的手動安裝方式請見
[n8n 文件](https://docs.n8n.io/integrations/community-nodes/installation/)。也可以從本儲存庫執行 `ceg n8n install`（從原始碼建置並
安裝到 `~/.n8n/nodes`），以及用 `ceg n8n workflow` 寫出範例工作流程。

## 快速開始（不需 API 金鑰）

1. 匯入 [`examples/screen-addresses.workflow.json`](examples/screen-addresses.workflow.json)。
2. 執行。**Mock** 供應者會篩查三個範例地址，回傳 `block`、`allow` 與 `review`。
3. 將 **Provider** 切換為實際來源。

## 操作（資源：Address）

| 操作 | 輸出 |
|---|---|
| Screen | `decision`、`reasons`、`sanctioned`、`risk_level`、`risk_score`、`labels`，以及原始的制裁與風險結果 |
| Get Risk Score | 等級、0–100 分數、標籤、來源出處 |
| Get Labels | 附來源與版本的歸屬標籤 |
| Screen Sanctions | 附名單來源出處的制裁旗標 |
| Get Fund Flow | 交易對手邊（深度、上限、時間窗） |
| Get Behavior | 首次與最後出現時間、次數、金額、旗標 |

**Screen** 會封鎖任何受制裁地址；風險達到 **Block At Level**（預設 `severe`）時也會封鎖，達到 **Review At Level**（預設 `medium`）
時送審。當供應者只能執行兩項檢查之一時，原因中會說明略過了哪一項。

**選項**以每次執行為單位：

- **Credit Budget**：超出預算的查詢以 `budget_exceeded` 失敗，開啟 *Continue On Fail* 時則以錯誤項目輸出。
- **Credit Cost per Call**。
- **Cache TTL**：重複查詢會被快取，快取命中不計費。
- **Include Usage**：在每個項目加入 `_usage`。

## 供應者

| 供應者 | 憑證 | 涵蓋範圍 |
|---|---|---|
| Mock（預設） | 無 | 全部，來自已設種子的 fixture |
| Intel Gateway | Crypto Intel Gateway API（基礎 URL + API 金鑰） | 你的 ChainEvidence Guard 閘道或 crypto-intel 模擬伺服器提供的一切 |
| BCS（非官方） | Crypto Intel BCS API | 風險、標籤、資金流向、行為。**非官方；與 BlockChain Security 無隸屬關係。** 依公開 API 文件實作。 |
| OFAC SDN List | 無（下載公布的 CSV，快取 6 小時） | 制裁 |
| EVM RPC | Crypto Intel EVM RPC（URL 以機密保存） | 從日誌取得 ERC-20 資金流向 |
| Esplora | 無（URL 參數） | 比特幣資金流向、行為 |
| TronGrid | 無（URL 參數） | TRON 資金流向、行為 |

## 憑證

- **Crypto Intel Gateway API**：基礎 URL 與 API 金鑰，以 `x-api-key` 傳送；以 `GET /v1/usage` 測試。
- **Crypto Intel BCS API（非官方）**：API 金鑰與基礎 URL。測試會對零地址執行一次標籤查詢，可能會用掉供應者的一點額度。
- **Crypto Intel EVM RPC**：RPC URL（以機密保存，因為託管的 RPC URL 通常內含金鑰）與其服務的鏈；以 `eth_chainId` 測試。

## 開發

```bash
pnpm --filter n8n-nodes-crypto-intel test   # 建置 + 測試（測試位於 ../../tests/n8n-nodes-crypto-intel）
pnpm --filter n8n-nodes-crypto-intel lint   # n8n-node lint，嚴格模式
node tools/vendor-wasm-host.ts              # 更新 vendored SDK（在儲存庫根目錄執行）
```

## 授權

MIT
