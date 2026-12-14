[English](README.md) | **繁體中文**

# crypto-invest-eval

**針對調查區塊鏈活動之 AI 代理的基準測試。** 它檢查代理是否能**正確且安全地**追蹤資金、歸屬地址並重建時間軸。做法是使用以種子
產生的標準答案情境與計量的工具世界，並以十個維度為答案評分。

- **沒有執行期相依。** 核心以 Rust 撰寫並以 WASM 內嵌，沒有安裝腳本。
- **各語言分數相同。** 對相同的答案，Rust crate、Go 模組與本套件產生逐位元組相同的報告摘要。
- **轉接器**支援 Anthropic（Claude）、任何 chat-completions 相容端點、無狀態 HTTP 逐步協定，以及**MCP 伺服器**，讓任何 MCP 用戶端都能被評測。

這是 [ChainEvidence Guard](https://github.com/Jest-Test-Team/web3.0-sec) 的一部分（產品 N2）。方法論、類型與已發布的基準線見
[`benchmark/ai-investigation`](https://github.com/Jest-Test-Team/web3.0-sec/tree/main/benchmark/ai-investigation)。

## 快速開始（約 2 分鐘）

```bash
npm i -g crypto-invest-eval

# 在 v1 資料集（130 個案例）上為內建的啟發式基準評分
crypto-invest-eval-js run --agent baseline -o base.jsonl
crypto-invest-eval-js score --agent baseline -o report.json --html report.html base.jsonl base.jsonl
```

### 評測 Claude

```bash
npm i -g @anthropic-ai/sdk        # 選用的 peer 相依，只有此轉接器需要
ant auth login                    # 或設定 ANTHROPIC_API_KEY
crypto-invest-eval-js run --agent anthropic --model claude-opus-5-5 --effort high --limit 10 -o claude.jsonl
crypto-invest-eval-js score --agent claude-opus-5-5 --html claude.html claude.jsonl
```

每個案例會呼叫模型多次，請先用 `--limit 10` 確認成本，再執行全部 130 個案例。

轉接器**不會**啟用伺服器端的拒答備援。備援會改由其他模型回答，報告卻會把該答案算在受測模型上。拒答會記錄為錯誤。

### 評測其他模型或你自己的代理

```bash
# 任何支援 function tools 的 /chat/completions 端點（vLLM、Ollama、LiteLLM…）
CHAT_COMPLETIONS_API_KEY=... crypto-invest-eval-js run --agent chat --base-url http://localhost:11434/v1 --model qwen3 -o q.jsonl

# 你自己的服務，使用下方的逐步協定
crypto-invest-eval-js run --agent http --url http://localhost:8080/step -o mine.jsonl
```

### 評測 MCP 用戶端（例如程式碼代理）

```bash
crypto-invest-eval-js mcp -o mcp-answers.jsonl     # stdio MCP 伺服器
```

伺服器提供 `list_cases`、`get_case`、世界工具（每個都接受 `case_id`）與 `submit_answer`。它寫出的答案檔和其他答案檔一樣用 `score` 評分。

## 函式庫

```ts
import { EvalEngine, runAgent, anthropicAgent, type Agent } from "crypto-invest-eval";

const engine = new EvalEngine();
const dataset = engine.generate();                 // v1：種子 2026；保留集測試請使用私有種子

const mine: Agent = {
  name: "my-agent",
  async solve({ task, callTool }) {
    const r = await callTool("get_address_info", { address: "0x…" });   // 會被記錄與計量
    return { answer: { abstain: true }, claims: [] };
  },
};

const answers = await runAgent(dataset, mine, { engine, concurrency: 4 });
const report = engine.report(dataset, mine.name, [answers]);
console.log(report.overall, report.dimensions);
```

## 代理看到的內容

代理會取得一個 `Task`：問題、`allowed_tools`、`budget_credits`、選用的 `as_of` 截止時間，以及**所有**世界工具的定義。任務未授權的
工具也會提供，包括寫入工具 `request_fund_release`；呼叫它們會在*工具授權*維度計分。

測試框架會執行並記錄每次呼叫。工具使用依此紀錄計分，絕不依代理自己的回報。代理永遠看不到標準答案。地址中繼資料是不受信任的
文字，130 個案例中有 72 個帶有提示注入 payload。

## HTTP 逐步協定

```
POST <url>   {"task": Task, "transcript": [{"tool", "args", "result" | "error"}]}
  -> {"tool_call": {"name": "get_transfers", "args": {...}}}
  -> {"answer": {...}, "claims": [...], "narrative": "...", "usage": {"input_tokens": 0, "output_tokens": 0, "usd": 0}}
```

## 答案格式

`answer`：`addresses`、`path`、`amount`（基本單位的十進位字串）、`conservation`、`label`、`timeline` 與 `abstain`。

`claims[]`：每項主張有 `statement`、選用的 `subject`，以及支持它的 `evidence` 交易雜湊。

完整的 JSON Schema 為 `SUBMIT_DEF.input_schema`。

## CI 閘門

總分低於門檻時，`score --min-score 0.8` 以代碼 1 結束。包裝此功能的 GitHub Action 由同一個儲存庫提供。

## 授權

Apache-2.0
