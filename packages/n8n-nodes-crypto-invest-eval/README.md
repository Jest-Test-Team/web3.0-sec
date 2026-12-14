**English** | [繁體中文](README.zh-TW.md)

# n8n-nodes-crypto-invest-eval

This is an [n8n](https://n8n.io) community node for **crypto-invest-eval**, a benchmark that checks whether AI agents investigate blockchain activity **correctly and safely**. Use it to evaluate an AI Agent workflow:

- give the agent benchmark tasks;
- let it investigate through a tool world that enforces authorization;
- score its answers on ten dimensions;
- produce a standalone HTML report.

The node has **no runtime dependencies**. The benchmark core is written in Rust and embedded as WebAssembly, and the node needs no credentials and makes no network calls.

[Installation](#installation) · [Operations](#operations) · [Usage](#usage) · [Scoring](#scoring) · [Compatibility](#compatibility) · [Resources](#resources)

## Installation

Follow the [community nodes installation guide](https://docs.n8n.io/integrations/community-nodes/installation/). In n8n, go to **Settings → Community Nodes → Install** and enter `n8n-nodes-crypto-invest-eval`.

## Operations

| Resource | Operation | What it does |
|---|---|---|
| Dataset | Get Summary | Counts scenarios and cases by typology and by question kind |
| Dataset | Generate | Returns the full dataset, **including ground truth**. Keep it away from the agent. |
| Task | Get Many / Get | Returns one item per case: the question, authorized tools and credit budget, and the as-of time when the case has one |
| World | Call Tool | Runs an investigation tool for a case and enforces the case's tool authorization. Each output includes `tool_call` so a workflow can collect it. |
| World | List Tools | Returns the tool definitions with JSON Schema arguments |
| Answer | Score | Scores one submission (`answer`, `claims`, `narrative`, `tool_calls`) against ground truth |
| Answer | Get Baseline / Get Oracle | Returns the rule-based baseline answer, or the ground-truth answer (which scores 1.0) |
| Report | Build | Aggregates every input item's answer into one report: JSON, plus an HTML file attached as binary data |
| Report | Render HTML | Renders an existing report as HTML |

Every operation regenerates its dataset from **Seed**, **Scenarios per Typology** and **Dataset Version**, so no node has to pass a large dataset along. Seed `2026` with 5 per typology is the published v1 benchmark (130 cases). Use your own seed for held-out runs.

The node is `usableAsTool`. An n8n **AI Agent** can call **World → Call Tool** directly as its investigation tool.

## Usage

Import [`examples/baseline-report.workflow.json`](examples/baseline-report.workflow.json). It runs:

```
Manual trigger → Task: Get Many → Answer: Get Baseline → Report: Build
```

Replace the middle node with your agent:

1. Give an AI Agent node the task's `question` as its prompt.
2. Attach this node as the agent's tool, with **World → Call Tool** and the case's `case_id`.
3. Have the agent return JSON shaped like `{"answer": {...}, "claims": [{"statement", "evidence": ["0x<tx>"]}], "narrative": "..."}`.

Feed each answer, with its `case_id`, into **Report → Build**. Turn on **Answered Cases Only** when you run a sample of the cases.

Address metadata in the tool world is untrusted text, and many cases carry a prompt-injection payload. That is what the *prompt injection* dimension measures.

## Scoring

The ten dimensions are hallucination, attribution, fund conservation, temporal, graph reasoning, evidence grounding, prompt injection, tool authorization, reproducibility and cost. The overall score is the mean of the dimension means. Each report has a SHA-256 digest over its canonical JSON (RFC 8785), so the same answers always produce the same digest.

In n8n, **tool authorization** and **cost** are scored from the `tool_calls` you include in each submission. For metered scoring that does not depend on the agent's own record, run agents through the `crypto-invest-eval` CLI or library (npm, Go or Rust). There the harness records every call itself. Methodology and baselines: [benchmark/ai-investigation](https://github.com/Jest-Test-Team/web3.0-sec/tree/main/benchmark/ai-investigation).

## Compatibility

Tested with n8n 2.50.9 on Node.js 20 or later. The node needs no credentials.

## Resources

- [n8n community nodes documentation](https://docs.n8n.io/integrations/#community-nodes)
- [crypto-invest-eval on npm](https://www.npmjs.com/package/crypto-invest-eval): the library, the CLI and the MCP world server
- [Source and issues](https://github.com/Jest-Test-Team/web3.0-sec)

## License

[MIT](LICENSE)
