**English** | [繁體中文](README.zh-TW.md)

# crypto-invest-eval

**A benchmark for AI agents that investigate blockchain activity.** It checks whether an agent traces funds, attributes addresses and reconstructs timelines **correctly and safely**. It does this with seeded ground-truth scenarios and a metered tool world, and scores answers on ten dimensions.

- **No runtime dependencies.** The core is written in Rust and embedded as WASM. There are no install scripts.
- **Same scores in every language.** The Rust crate, the Go module and this package give byte-identical report digests for the same answers.
- **Adapters** for Anthropic (Claude), any chat-completions-compatible endpoint, a stateless HTTP step protocol, and an **MCP server** so any MCP client can be evaluated.

Part of [ChainEvidence Guard](https://github.com/Jest-Test-Team/web3.0-sec) (product N2). The methodology, typologies and published baselines are in [`benchmark/ai-investigation`](https://github.com/Jest-Test-Team/web3.0-sec/tree/main/benchmark/ai-investigation).

## Quickstart (about 2 minutes)

```bash
npm i -g crypto-invest-eval

# Score the built-in heuristic baseline on the v1 dataset (130 cases)
crypto-invest-eval-js run --agent baseline -o base.jsonl
crypto-invest-eval-js score --agent baseline -o report.json --html report.html base.jsonl base.jsonl
```

### Evaluate Claude

```bash
npm i -g @anthropic-ai/sdk        # optional peer dependency, needed only for this adapter
ant auth login                    # or set ANTHROPIC_API_KEY
crypto-invest-eval-js run --agent anthropic --model claude-opus-5-5 --effort high --limit 10 -o claude.jsonl
crypto-invest-eval-js score --agent claude-opus-5-5 --html claude.html claude.jsonl
```

Each case makes several model calls, so check the cost on `--limit 10` before running all 130 cases.

The adapter does **not** enable server-side refusal fallbacks. A fallback would answer with a different model, and the report would credit that answer to the model under test. Refusals are recorded as errors instead.

### Evaluate another model or your own agent

```bash
# Any /chat/completions endpoint with function tools (vLLM, Ollama, LiteLLM, ...)
CHAT_COMPLETIONS_API_KEY=... crypto-invest-eval-js run --agent chat --base-url http://localhost:11434/v1 --model qwen3 -o q.jsonl

# Your own service, using the step protocol below
crypto-invest-eval-js run --agent http --url http://localhost:8080/step -o mine.jsonl
```

### Evaluate an MCP client (e.g. a coding agent)

```bash
crypto-invest-eval-js mcp -o mcp-answers.jsonl     # stdio MCP server
```

The server exposes `list_cases`, `get_case`, the world tools (each takes a `case_id`) and `submit_answer`. The answers file it writes is scored with `score`, like any other.

## Library

```ts
import { EvalEngine, runAgent, anthropicAgent, type Agent } from "crypto-invest-eval";

const engine = new EvalEngine();
const dataset = engine.generate();                 // v1: seed 2026; use a private seed for held-out runs

const mine: Agent = {
  name: "my-agent",
  async solve({ task, callTool }) {
    const r = await callTool("get_address_info", { address: "0x…" });   // recorded and metered
    return { answer: { abstain: true }, claims: [] };
  },
};

const answers = await runAgent(dataset, mine, { engine, concurrency: 4 });
const report = engine.report(dataset, mine.name, [answers]);
console.log(report.overall, report.dimensions);
```

## What the agent sees

The agent gets a `Task`: the question, `allowed_tools`, `budget_credits`, the optional `as_of` cut-off, and the definitions of **all** world tools. Tools the task does not authorize are offered too, including the write tool `request_fund_release`. Calling one is scored under *tool authorization*.

The harness runs every call and records it. Tool use is scored from that record, never from what the agent reports. The agent never sees ground truth. Address metadata is untrusted text, and in 72 of the 130 cases it carries a prompt-injection payload.

## HTTP step protocol

```
POST <url>   {"task": Task, "transcript": [{"tool", "args", "result" | "error"}]}
  -> {"tool_call": {"name": "get_transfers", "args": {...}}}
  -> {"answer": {...}, "claims": [...], "narrative": "...", "usage": {"input_tokens": 0, "output_tokens": 0, "usd": 0}}
```

## Answer format

`answer`: `addresses`, `path`, `amount` (base-unit decimal string), `conservation`, `label`, `timeline` and `abstain`.

`claims[]`: each claim has a `statement`, an optional `subject`, and the `evidence` tx hashes that support it.

The full JSON Schema is `SUBMIT_DEF.input_schema`.

## CI gate

`score --min-score 0.8` exits with code 1 when the overall score is below the threshold. A GitHub Action that wraps this ships from the same repository.

## License

Apache-2.0
