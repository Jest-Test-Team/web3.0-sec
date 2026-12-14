[English](README.md) | **繁體中文**

# ceg-evidence

適用於 Node.js 與瀏覽器的**可驗證區塊鏈證據包**。這是 ChainEvidence Guard 的產品 N1。

- 將以太坊交易與帳戶狀態收集成封存的 `ceg-evidence/1` 證據包，其中包含已對照區塊頭檢查的 Merkle-Patricia **包含證明**。
- 加入簽章、監管鏈事件與 RFC 3161 時間戳記。
- 離線驗證。
- 匯出 CASE/UCO JSON-LD。

**零執行期相依、沒有安裝腳本。** Rust 核心以內嵌的 WebAssembly 模組提供，與 Rust `ceg-evidence` CLI 及 Go `go/evidence`
套件是同一套程式碼。

```bash
npm install ceg-evidence
```

## 快速開始（10 分鐘）

```ts
import { EvidenceEngine, Rpc, collect, anchorFrom } from "ceg-evidence";

const eng = new EvidenceEngine();
const rpc = new Rpc("http://127.0.0.1:8545");            // 例如本機 anvil：make infra-up
const input = await collect(rpc, { case: { case_id: "CASE-1", title: "Drain" }, actor: "Analyst", txs: [txHash], accounts: [addr] });
let bundle = eng.build(input);                            // 依區塊頭重新檢查每個證明
const key = eng.keygen(crypto.getRandomValues(new Uint8Array(32)));
bundle = eng.sign(bundle, key, "Analyst");

const anchor = await anchorFrom([new Rpc(urlA), new Rpc(urlB)], 1, blockNumber);   // 獨立的來源
const report = eng.verify({ bundle, anchors: [anchor], trustKeys: [{ ...key, secret: undefined }], requireAnchor: true });
console.log(report.valid, report.anchored, report.checks);
```

也提供 CLI：`npx ceg-evidence-js verify bundle.json --anchor 1:0x… --trust-key analyst.pub.json --require-anchor`。結束代碼為
`0` 有效、`1` 無效、`2` 用法錯誤。

## 有效報告的意義

| 欄位 | 意義 |
|---|---|
| `valid` | 沒有任何檢查失敗：摘要、區塊頭雜湊、證明、監管鏈與簽章（有提供信任儲存區時）全部成立。 |
| `anchored` | 每個區塊都能追溯到你信任的雜湊。沒有錨定時，證明只能顯示證據包內部一致。 |
| `facts`／`inferences`／`observed_claims` | 分開保存。情資標籤是附來源出處的觀測主張，鏈上沒有任何東西能證明它們。 |

狀態證明不是包含證明。它顯示某區塊時的餘額，並不顯示是哪筆交易移動了資金。

`collect` 在來源出處中只記錄 RPC 主機名稱，因為 RPC URL 常內含 API 金鑰。
