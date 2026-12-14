[English](README.md) | **繁體中文**

# crypto-intel-mcp

區塊鏈情資的唯讀 [Model Context Protocol](https://modelcontextprotocol.io) 伺服器。AI 代理可以查詢地址的**風險、標籤、制裁狀態、
資金流向與行為**，卻無法取得移動資金的能力。每次呼叫都要通過三項檢查：

- **逐工具授權**：每個工具可限制給指定的呼叫者，或停用；
- **查詢預算**：每位呼叫者的總量與每個工具的上限；
- **供應者額度預算**：SDK 的 API Credit Guard，含快取與進行中請求去重。

它建構於 [`crypto-intel-sdk`](../sdk-typescript)，是 [ChainEvidence Guard](../../README.zh-TW.md) 的一部分。伺服器沒有其他執行期
相依，MCP 實作本身也沒有相依。**預設使用模擬供應者**，因此不需 API 金鑰即可執行。

## 快速開始

```bash
npx -y crypto-intel-mcp --help
```

Claude Desktop、Claude Code 或任何 MCP 用戶端（見 [`examples/claude-desktop.json`](examples/claude-desktop.json)）：

```json
{ "mcpServers": { "crypto-intel": { "command": "npx", "args": ["-y", "crypto-intel-mcp", "--audit", "-"],
  "env": { "CEG_INTEL_PROVIDERS": "mock", "CEG_INTEL_BUDGET": "500" } } } }
```

```bash
claude mcp add crypto-intel -- npx -y crypto-intel-mcp
```

接著可以這樣問：*「篩查 ethereum 上的 0x8e301e91e25068d91864f743fe650695b64133ca 並解釋其風險。」*

也可以從本儲存庫的 `ceg` CLI 執行：`ceg mcp intel …`（會以你的參數執行已發布的 `@jef-ai/crypto-intel-mcp`）。

## 工具

| 工具 | 回傳內容 |
|---|---|
| `intel_risk_score` | 等級、0–100 分數、原因、供應者來源出處 |
| `intel_labels` | 歸屬標籤（實體、類別、來源） |
| `intel_sanctions` | 附名單來源出處的制裁篩查（例如 OFAC SDN） |
| `intel_fund_flow` | 流入與流出的交易對手資金流（`from_ts`、`to_ts`、`depth` ≤ 3、`limit` ≤ 200） |
| `intel_behavior` | 首次／最後出現時間、次數、金額、行為旗標 |
| `intel_usage` | 呼叫者剩餘的查詢預算與額度預算 |
| `intel_providers` | 已設定的供應者，依備援順序 |

每個工具都標註 `readOnlyHint: true` 與 `destructiveHint: false`。每個結果都帶有 `request_id`，並以 `X-Request-Id` 轉送給上游。
工具錯誤有穩定的代碼：`invalid_address`、`invalid_argument`、`denied_tool`、`denied_chain`、`denied_address`、`denied_query_budget`、
`denied_tool_budget`、`budget_exceeded`、`unsupported`、`provider_unavailable`、`provider_error`。

地址會在呼叫任何供應者**之前**依鏈家族檢查（字元集與長度）。來自供應者的標籤文字會以「資料，而非指示」的方式描述給模型。

## 供應者與額度

使用與 SDK 相同的環境變數：

- `CEG_INTEL_PROVIDERS=mock,ofac,bcs,evm,esplora,trongrid,ceghttp`
- `CEG_INTEL_BUDGET`（每個時間窗的額度，0 = 無上限）、`CEG_INTEL_WINDOW_MS`、`CEG_INTEL_COST`、`CEG_INTEL_CACHE_TTL_MS`
- `CEG_INTEL_FALLBACK=1`
- `BCS_API_KEY`、`CEG_EVM_RPC_URL`…

`bcs` 供應者為**非官方實作，與 BlockChain Security 無隸屬關係**，依公開 API 文件撰寫。

## 政策

`--policy policy.json`（見 [`examples/policy.json`](examples/policy.json)）：

```json
{
  "default": { "allow": true, "principals": ["analyst", "stdio"] },
  "tools": { "intel_fund_flow": { "max_calls": 50 }, "intel_behavior": { "allow": false } },
  "max_queries": 300,
  "chains": ["ethereum", "bitcoin", "tron"],
  "deny_addresses": ["0x…internal treasury…"]
}
```

呼叫者無權使用的工具也不會出現在該呼叫者的 `tools/list` 中。沒有政策檔時，伺服器允許所有工具，並限制每位呼叫者 500 次查詢。

## 遠端（Streamable HTTP）

```bash
crypto-intel-mcp hash-token "$ANALYST_TOKEN"          # -> 64 個十六進位字元
echo '{"<sha256>": "analyst"}' > tokens.json
crypto-intel-mcp --http 8787 --tokens tokens.json --policy policy.json --audit audit.jsonl
```

HTTP 模式一律需要 bearer token，且只儲存其 SHA-256 雜湊。每個 token 對應到一個主體（principal），政策規則依主體套用。伺服器
預設綁定 `127.0.0.1`（除非傳入 `--host`）；除非來源以 `--origin` 列出，否則拒絕跨來源的瀏覽器請求（防 DNS rebinding）；請求內容
上限為 1 MiB。請以反向代理在前方提供 TLS（`infro/` 的閘道已經這麼做）。

## 稽核日誌

`--audit file.jsonl`（僅擁有者可讀寫）或 `--audit -`（stderr；stdio 模式下 stdout 保持乾淨）會為每次呼叫寫入一行：

```json
{"at":"2026-12-12T09:30:00.000Z","principal":"analyst","tool":"intel_sanctions","args":{"chain":"ethereum","address":"0x…"},"outcome":"ok","ms":3}
```

`outcome` 為 `ok`、`denied`、`error` 或 `unknown_tool`。

## 作為函式庫使用

```ts
import { clientFromEnv } from "crypto-intel-sdk";
import { createIntelMcp } from "crypto-intel-mcp";

const { server } = createIntelMcp({ client: await clientFromEnv(), policy: { max_queries: 100 }, extraTools: [] });
await server.serveStdio();
```

[`crypto-investigation-mcp`](../investigation-mcp) 就是透過 `extraTools`，在相同的授權與預算之上加入其工作流程工具。

## 授權

Apache-2.0
