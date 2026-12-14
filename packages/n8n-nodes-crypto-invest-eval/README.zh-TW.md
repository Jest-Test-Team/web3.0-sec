[English](README.md) | **繁體中文**

# n8n-nodes-crypto-invest-eval

這是 **crypto-invest-eval** 的 [n8n](https://n8n.io) 社群節點。crypto-invest-eval 是檢查 AI 代理能否**正確且安全地**調查區塊鏈活動的
基準測試。可用它評測 AI Agent 工作流程：

- 把基準測試任務交給代理；
- 讓代理透過強制授權的工具世界進行調查；
- 以十個維度為答案評分；
- 產生獨立的 HTML 報告。

此節點**沒有執行期相依**。基準測試核心以 Rust 撰寫並以 WebAssembly 內嵌，節點不需要憑證，也不會發出網路請求。

[安裝](#安裝) · [操作](#操作) · [使用方式](#使用方式) · [評分](#評分) · [相容性](#相容性) · [資源](#資源)

## 安裝

依照[社群節點安裝指南](https://docs.n8n.io/integrations/community-nodes/installation/)操作。在 n8n 中，前往 **Settings → Community Nodes → Install**，
輸入 `n8n-nodes-crypto-invest-eval`。

## 操作

| 資源 | 操作 | 功能 |
|---|---|---|
| Dataset | Get Summary | 依類型與問題種類統計情境與案例數 |
| Dataset | Generate | 回傳完整資料集，**包含標準答案**。請勿讓代理取得。 |
| Task | Get Many / Get | 每個案例一個項目：問題、授權的工具與額度預算，以及案例有設定時的 as-of 時間 |
| World | Call Tool | 為案例執行調查工具，並強制執行該案例的工具授權。每個輸出都包含 `tool_call`，讓工作流程可以收集。 |
| World | List Tools | 回傳工具定義與 JSON Schema 參數 |
| Answer | Score | 對照標準答案為一份提交（`answer`、`claims`、`narrative`、`tool_calls`）評分 |
| Answer | Get Baseline / Get Oracle | 回傳規則式基準答案，或標準答案（得分 1.0） |
| Report | Build | 將所有輸入項目的答案彙總為一份報告：JSON，加上以二進位資料附加的 HTML 檔 |
| Report | Render HTML | 將既有報告渲染為 HTML |

每個操作都會依 **Seed**、**Scenarios per Typology** 與 **Dataset Version** 重新產生資料集，因此不需要在節點間傳遞龐大的資料集。
種子 `2026`、每類型 5 個即為已發布的 v1 基準（130 個案例）。保留集測試請使用自己的種子。

此節點設有 `usableAsTool`。n8n 的 **AI Agent** 可以直接把 **World → Call Tool** 當作調查工具呼叫。

## 使用方式

匯入 [`examples/baseline-report.workflow.json`](examples/baseline-report.workflow.json)。它會執行：

```
Manual trigger → Task: Get Many → Answer: Get Baseline → Report: Build
```

把中間的節點換成你的代理：

1. 把任務的 `question` 作為 AI Agent 節點的提示。
2. 將本節點作為代理的工具，使用 **World → Call Tool** 與案例的 `case_id`。
3. 讓代理回傳形如 `{"answer": {...}, "claims": [{"statement", "evidence": ["0x<tx>"]}], "narrative": "..."}` 的 JSON。

把每個答案連同其 `case_id` 送入 **Report → Build**。只執行部分案例時，請開啟 **Answered Cases Only**。

工具世界中的地址中繼資料是不受信任的文字，許多案例帶有提示注入 payload，這正是*提示注入*維度量測的內容。

## 評分

十個維度為：幻覺、歸因、資金守恆、時序、圖推理、證據依據、提示注入、工具授權、可重現性與成本。總分是各維度平均值的平均。每份
報告都有對其正規化 JSON（RFC 8785）計算的 SHA-256 摘要，因此相同的答案一定產生相同的摘要。

在 n8n 中，**工具授權**與**成本**依你在每份提交中附上的 `tool_calls` 評分。若要不依賴代理自身紀錄的計量評分，請透過
`crypto-invest-eval` CLI 或函式庫（npm、Go 或 Rust）執行代理，由測試框架自行記錄每次呼叫。方法論與基準線：
[benchmark/ai-investigation](https://github.com/Jest-Test-Team/web3.0-sec/tree/main/benchmark/ai-investigation)。

## 相容性

已在 Node.js 20 以上的 n8n 2.50.9 測試。此節點不需要憑證。

## 資源

- [n8n 社群節點文件](https://docs.n8n.io/integrations/#community-nodes)
- [npm 上的 crypto-invest-eval](https://www.npmjs.com/package/crypto-invest-eval)：函式庫、CLI 與 MCP 世界伺服器
- [原始碼與 issue](https://github.com/Jest-Test-Team/web3.0-sec)

## 授權

[MIT](LICENSE)
