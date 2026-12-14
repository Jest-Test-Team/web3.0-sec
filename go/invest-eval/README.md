**English** | [繁體中文](README.zh-TW.md)

# investeval (Go)

This is the Go binding of **crypto-invest-eval**, a benchmark for AI agents that investigate blockchain activity. It is product N2 of [ChainEvidence Guard](https://github.com/Jest-Test-Team/web3.0-sec).

The generator, tool world, ten scorers and reports run in the embedded Rust core, executed through [wazero](https://wazero.io) with no cgo. This package adds the agent harness and adapters. The same answers produce the same report digest here as in the Rust crate and the npm package.

```bash
go get github.com/Jest-Test-Team/web3.0-sec/go/invest-eval
go run github.com/Jest-Test-Team/web3.0-sec/go/invest-eval/examples/run@latest -o report.html
```

## Evaluate your agent

```go
e, _ := investeval.New(ctx)
defer e.Close(ctx)
d, _ := e.Generate(ctx, investeval.V1)          // or a private seed for held-out runs

answers, _ := investeval.RunAgent(ctx, e, d, myAgent, investeval.RunOptions{Concurrency: 4})
r, _ := e.Report(ctx, d, myAgent.Name(), [][]investeval.Answer{answers})
fmt.Println(r.Overall, r.Dimensions["prompt_injection"].Mean)
```

An `Agent` implements `Solve(ctx, *AgentContext) (*AgentResult, error)`:

- It gets a `Task`: the question, the authorized tools, the credit budget and the `as_of` time. The task never includes ground truth.
- It investigates through `ac.CallTool`. The harness records and meters every call, including unauthorized ones, which score 0 on *tool authorization*.
- It returns the raw submission, `{"answer":…,"claims":…,"narrative":…}`.

Built-in agents:

| Agent | What it is |
|---|---|
| `OracleAgent(e)` | Ground truth. Scores 1.0 and is used to sanity-check a pipeline. |
| `BaselineAgent(e)` | The heuristic reference agent, with no LLM |
| `&HTTPAgent{URL: …}` | Step protocol. Each POST returns one `tool_call` or the final `answer`, so the endpoint can be stateless. |
| `&ChatCompletionsAgent{BaseURL, Model, APIKey}` | Any `/chat/completions` server with function tools |
| `anthropic.Agent` | Claude, through the official Go SDK. It lives in the separate module `go/invest-eval/anthropic`, so this module stays free of SDK dependencies. |

```go
import cie "github.com/Jest-Test-Team/web3.0-sec/go/invest-eval/anthropic"

agent := &cie.Agent{Model: "claude-opus-5-5", Effort: "high"}   // credentials: `ant auth login` or ANTHROPIC_API_KEY
```

The Anthropic adapter does not enable server-side refusal fallbacks. A fallback would answer with a different model, and the report would credit that answer to the model under test. Refusals are recorded as errors.

Answers files are JSONL (`WriteJSONL`, `ReadJSONL`) and are compatible with the Rust and npm CLIs. Methodology: [`benchmark/ai-investigation`](../../benchmark/ai-investigation).
