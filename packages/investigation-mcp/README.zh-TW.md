[English](README.md) | **繁體中文**

# crypto-investigation-mcp

用於**區塊鏈調查**的 MCP 伺服器。AI 代理可以開立案件、追蹤資金、查詢過去某時間點已知的資訊、記下推理過程，並把一切封存成任何人都能
離線檢查的**可驗證證據包**。

它建構於 [ChainEvidence Guard](../../README.zh-TW.md) 的三個部分：

| 層 | 來源 |
|---|---|
| 唯讀情資工具、逐工具授權、查詢與額度預算、稽核日誌、stdio 與 HTTP 傳輸 | [`crypto-intel-mcp`](../mcp-server)（E2） |
| 證據包：封存摘要、監管鏈、簽章、離線驗證器 | [`ceg-evidence`](../evidence)（N1） |
| 無前視偏差的時間點標籤歷史 | 時態情資引擎（N4），透過 `CEG_TEMPORAL_URL` |

預設使用模擬供應者，因此不需 API 金鑰即可執行。它的任何動作都無法移動資金，唯一會寫入的是它自己的案件檔。

## 快速開始

```bash
ceg evidence keygen -o analyst.json          # 或任何來自 ceg-evidence 的 Ed25519／P-256 金鑰檔
claude mcp add crypto-investigation -- npx -y crypto-investigation-mcp --cases-dir ./cases --key ./analyst.json
```

接著依照 [`examples/walkthrough.zh-TW.md`](examples/walkthrough.zh-TW.md) 操作。Claude Desktop 請見 [`examples/claude-desktop.json`](examples/claude-desktop.json)。
也可以從本儲存庫執行 `ceg mcp investigation …`（以你的參數執行已發布的 `@jef-ai/crypto-investigation-mcp`）。

## 工具

| 工具 | 類型 | 功能 |
|---|---|---|
| `intel_risk_score`、`intel_labels`、`intel_sanctions`、`intel_fund_flow`、`intel_behavior` | 讀取 | E2 查詢；傳入 `case_id` 可將結果記錄為觀測 |
| `trace_funds` | 讀取 | 廣度優先追蹤（`out`／`in`／`both`）。遇到交易所、混幣器與跨鏈橋、達到 `max_hops`／`max_nodes`，或額度用完時停止（回傳部分圖並標示 `stopped: "budget_exceeded"`）。`as_of`／`from_ts`／`to_ts` 限制時間窗。回傳節點、邊、終點，以及抵達各終點的金額。 |
| `labels_as_of` | 讀取 | 過去某時間點所記錄的標籤（N4）。**絕不**以今天的標籤代替：沒有歷史資料來源時以 `history_unavailable` 失敗。 |
| `case_open`、`case_list`、`case_get`、`case_add_note` | 案件 | 具只能附加之筆記的案件，筆記標示為 `fact`、`inference` 或 `hypothesis` |
| `evidence_build` | 案件 | 將觀測封存為 N1 證據包。觀測會成為附供應者來源出處的**觀測主張**，筆記以檔案附加。每項主張都必須引用支持它的觀測，並標示為事實或推論。證據包以 `--key` 簽署。 |
| `evidence_verify` | 讀取 | 離線驗證證據包（內嵌或存在案件中的檔案） |
| `intel_usage`、`intel_providers` | 讀取 | 預算與供應者 |

供應者的標籤或風險分數會記錄為該供應者*所說的內容*並附來源出處，絕不會被呈現為可證明的事實。標籤文字會以「資料，而非指示」的方式描述給模型。

## 設定

| 旗標／環境變數 | 意義 |
|---|---|
| `--cases-dir DIR` | 持久化案件（`<id>.case.json`，僅擁有者可讀寫）與證據包（`<id>/evidence-<digest>.json`）。未設定時案件只存在記憶體中，證據包以內嵌方式回傳。 |
| `--key file` | 簽署金鑰（私密金鑰檔）。此處拒絕公鑰。 |
| `--trust-key file` | `evidence_verify` 額外信任的公鑰 |
| `--policy file` | 與 crypto-intel-mcp 相同格式，例如將 `evidence_build` 限制為 `["lead"]`。 |
| `--audit file\|-` | 每次呼叫的 JSONL 稽核日誌 |
| `--http PORT --tokens tokens.json` | 使用雜湊 bearer token 的 Streamable HTTP（見 crypto-intel-mcp） |
| `CEG_INTEL_*`、`BCS_API_KEY`… | 供應者與額度預算（crypto-intel-sdk）。BCS 供應者為非官方實作且無隸屬關係。 |
| `CEG_TEMPORAL_URL`、`CEG_TEMPORAL_API_KEY` | 標籤歷史：`GET {url}/v1/labels/{chain}/{address}?as_of=RFC3339` |

## 作為函式庫使用

```ts
import { clientFromEnv } from "crypto-intel-sdk";
import { CaseStore, createInvestigationMcp } from "crypto-investigation-mcp";

const { server } = createInvestigationMcp({ client: await clientFromEnv(), cases: new CaseStore({ dir: "./cases" }) });
await server.serveStdio();
```

`traceFunds(client, subject, query)` 也可以單獨使用。

## 限制

- 追蹤依循供應者回報的資金流，準確度受限於供應者的涵蓋範圍與時間窗。
- 證據包證明的是*觀測到什麼、何時、從誰那裡*。供應者的標籤無法在鏈上證明。當主張依賴某筆交易時，請以 `ceg evidence collect`
  加入鏈上包含證明。

## 授權

Apache-2.0
