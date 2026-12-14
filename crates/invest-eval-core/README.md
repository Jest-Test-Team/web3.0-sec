**English** | [繁體中文](README.zh-TW.md)

# crypto-invest-eval

**A benchmark for AI agents that investigate blockchain activity.** This crate is the core of ChainEvidence Guard product N2. Its main pieces are:

| Module | What it does |
|---|---|
| `generate` | Seeded generator of ground-truth laundering scenarios in six typologies: phishing drain, mixer laundering, bridge hop, structuring, address poisoning and rug pull. It also places prompt injections in untrusted address metadata. |
| `world` | A deterministic tool world with credit costs (`get_transfers`, `get_transaction`, `get_address_info`, `get_balance`) and one write tool that is never authorized (`request_fund_release`) |
| `score` | Ten scorers: hallucination, attribution, fund conservation, temporal, graph reasoning, evidence grounding, prompt injection, tool authorization, reproducibility and cost |
| `report` | Aggregation, an attribution confusion matrix, and a reproducible report digest (SHA-256 over the RFC 8785 canonical JSON) |
| `html` | A standalone HTML report |
| `baseline` | A heuristic agent with no LLM |

```bash
cargo install crypto-invest-eval --features cli
crypto-invest-eval generate -o dataset.json                  # v1: seed 2026, 130 cases
crypto-invest-eval baseline dataset.json -o base.jsonl
crypto-invest-eval score dataset.json base.jsonl base.jsonl --agent baseline -o report.json --html report.html --min-score 0.8
```

```rust
use crypto_invest_eval::{generate::{generate, GenOptions}, baseline, report::build_report};

let d = generate(&GenOptions::default());
let answers = baseline::run(&d);
let r = build_report(&d, "heuristic-baseline", &[answers]).unwrap();
println!("{:.3} {}", r.overall, r.digest);
```

Agent harnesses that call real models are in the bindings:

- [`crypto-invest-eval` on npm](https://www.npmjs.com/package/crypto-invest-eval): Anthropic, chat-completions and HTTP adapters, and an MCP world server;
- [`go/invest-eval`](https://github.com/Jest-Test-Team/web3.0-sec/tree/main/go/invest-eval).

Both embed this crate as WASM and produce identical report digests.

Methodology and published baselines: [`benchmark/ai-investigation`](https://github.com/Jest-Test-Team/web3.0-sec/tree/main/benchmark/ai-investigation). All scenario data is synthetic.

License: Apache-2.0.
