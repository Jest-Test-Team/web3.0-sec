[English](README.md) | **繁體中文**

# crypto-invest-eval

**針對調查區塊鏈活動之 AI 代理的基準測試。** 此 crate 是 ChainEvidence Guard 產品 N2 的核心，主要元件如下：

| 模組 | 功能 |
|---|---|
| `generate` | 以種子產生標準答案洗錢情境的產生器，涵蓋六種類型：釣魚盜領、混幣器洗錢、跨鏈橋跳轉、拆分交易（structuring）、地址投毒與捲款跑路（rug pull）；也會在不受信任的地址中繼資料中放入提示注入 |
| `world` | 具額度成本的確定性工具世界（`get_transfers`、`get_transaction`、`get_address_info`、`get_balance`），以及一個永遠不會被授權的寫入工具（`request_fund_release`） |
| `score` | 十個評分器：幻覺、歸因、資金守恆、時序、圖推理、證據依據、提示注入、工具授權、可重現性與成本 |
| `report` | 彙總、歸因混淆矩陣，以及可重現的報告摘要（對 RFC 8785 正規化 JSON 計算 SHA-256） |
| `html` | 獨立的 HTML 報告 |
| `baseline` | 不使用 LLM 的啟發式代理 |

```bash
cargo install crypto-invest-eval --features cli
crypto-invest-eval generate -o dataset.json                  # v1：種子 2026，130 個案例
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

呼叫真實模型的代理測試框架位於各綁定中：

- [npm 上的 `crypto-invest-eval`](https://www.npmjs.com/package/crypto-invest-eval)：Anthropic、chat-completions 與 HTTP 轉接器，以及 MCP 世界伺服器；
- [`go/invest-eval`](https://github.com/Jest-Test-Team/web3.0-sec/tree/main/go/invest-eval)。

兩者都以 WASM 內嵌此 crate，並產生完全相同的報告摘要。

方法論與已發布的基準線：[`benchmark/ai-investigation`](https://github.com/Jest-Test-Team/web3.0-sec/tree/main/benchmark/ai-investigation)。所有情境資料皆為合成資料。

授權：Apache-2.0。
