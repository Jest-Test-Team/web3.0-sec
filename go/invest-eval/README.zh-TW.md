[English](README.md) | **繁體中文**

# investeval（Go）

這是 **crypto-invest-eval** 的 Go 綁定。crypto-invest-eval 是針對調查區塊鏈活動之 AI 代理的基準測試，也是
[ChainEvidence Guard](https://github.com/Jest-Test-Team/web3.0-sec) 的產品 N2。

產生器、工具世界、十個評分器與報告都在內嵌的 Rust 核心中執行，透過 [wazero](https://wazero.io) 運作，不需要 cgo。此套件另外
提供代理測試框架與轉接器。相同的答案在這裡、Rust crate 與 npm 套件中都會產生相同的報告摘要。

```bash
go get github.com/Jest-Test-Team/web3.0-sec/go/invest-eval
go run github.com/Jest-Test-Team/web3.0-sec/go/invest-eval/examples/run@latest -o report.html
```

## 評測你的代理

```go
e, _ := investeval.New(ctx)
defer e.Close(ctx)
d, _ := e.Generate(ctx, investeval.V1)          // 或使用私有種子進行保留集測試

answers, _ := investeval.RunAgent(ctx, e, d, myAgent, investeval.RunOptions{Concurrency: 4})
r, _ := e.Report(ctx, d, myAgent.Name(), [][]investeval.Answer{answers})
fmt.Println(r.Overall, r.Dimensions["prompt_injection"].Mean)
```

`Agent` 需實作 `Solve(ctx, *AgentContext) (*AgentResult, error)`：

- 它會取得一個 `Task`：問題、授權的工具、額度預算與 `as_of` 時間。任務絕不包含標準答案。
- 它透過 `ac.CallTool` 進行調查。測試框架會記錄並計量每次呼叫，包括未授權的呼叫——這類呼叫在*工具授權*維度得 0 分。
- 它回傳原始提交內容 `{"answer":…,"claims":…,"narrative":…}`。

內建代理：

| 代理 | 說明 |
|---|---|
| `OracleAgent(e)` | 標準答案。得分 1.0，用於檢查流程是否正確。 |
| `BaselineAgent(e)` | 啟發式參考代理，不使用 LLM |
| `&HTTPAgent{URL: …}` | 逐步協定。每次 POST 回傳一個 `tool_call` 或最終 `answer`，因此端點可以是無狀態的。 |
| `&ChatCompletionsAgent{BaseURL, Model, APIKey}` | 任何支援 function tools 的 `/chat/completions` 伺服器 |
| `anthropic.Agent` | 透過官方 Go SDK 使用 Claude。它位於獨立模組 `go/invest-eval/anthropic`，讓本模組不依賴 SDK。 |

```go
import cie "github.com/Jest-Test-Team/web3.0-sec/go/invest-eval/anthropic"

agent := &cie.Agent{Model: "claude-opus-5-5", Effort: "high"}   // 憑證：`ant auth login` 或 ANTHROPIC_API_KEY
```

Anthropic 轉接器不會啟用伺服器端的拒答備援。備援會改由其他模型回答，報告卻會把該答案算在受測模型上。拒答會記錄為錯誤。

答案檔為 JSONL（`WriteJSONL`、`ReadJSONL`），與 Rust 及 npm CLI 相容。方法論：[`benchmark/ai-investigation`](../../benchmark/ai-investigation)。
