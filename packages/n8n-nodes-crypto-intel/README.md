**English** | [繁體中文](README.zh-TW.md)

# n8n-nodes-crypto-intel

An [n8n](https://n8n.io) community node for **crypto intelligence**: address risk, labels, sanctions screening, fund flow and behaviour. It also has a one-step **Screen** operation that returns an `allow` / `review` / `block` decision for KYT and compliance workflows.

It is part of [ChainEvidence Guard](../../README.md) and runs the same code as [`crypto-intel-sdk`](../sdk-typescript), vendored at build time, so the package has **no runtime dependencies**. Every HTTP call goes through n8n's own request helpers, so proxies, TLS settings and credential injection work as usual. The node is usable as an AI Agent tool.

## Install

In n8n: **Settings → Community Nodes → Install**, then enter `n8n-nodes-crypto-intel`. For self-hosted manual installs, see the [n8n docs](https://docs.n8n.io/integrations/community-nodes/installation/). From a checkout of this repository, `ceg n8n install` builds the node and installs it into `~/.n8n/nodes`, and `ceg n8n workflow` writes the example workflow.

## Quickstart (no API key)

1. Import [`examples/screen-addresses.workflow.json`](examples/screen-addresses.workflow.json).
2. Run it. The **Mock** provider screens three sample addresses and returns `block`, `allow` and `review`.
3. Switch **Provider** to a real source.

## Operations (resource: Address)

| Operation | Output |
|---|---|
| Screen | `decision`, `reasons`, `sanctioned`, `risk_level`, `risk_score`, `labels`, plus the raw sanctions and risk results |
| Get Risk Score | level, score 0–100, labels, provenance |
| Get Labels | attribution labels with source and version |
| Screen Sanctions | sanctioned flag with list provenance |
| Get Fund Flow | counterparty edges (depth, limit, time window) |
| Get Behavior | first and last seen, counts, volumes, flags |

**Screen** blocks any sanctioned address. It also blocks at or above **Block At Level** (default `severe`) and sends to review at or above **Review At Level** (default `medium`). When a provider can only do one of the two checks, the reasons say which check was skipped.

**Options** apply per execution:

- **Credit Budget**: lookups beyond it fail with `budget_exceeded`, or come out as error items when *Continue On Fail* is on.
- **Credit Cost per Call**.
- **Cache TTL**: repeated lookups are cached, and cache hits are free.
- **Include Usage**: adds `_usage` to each item.

## Providers

| Provider | Credential | Covers |
|---|---|---|
| Mock (default) | none | everything, from seeded fixtures |
| Intel Gateway | Crypto Intel Gateway API (base URL + API key) | everything your ChainEvidence Guard gateway, or the crypto-intel mock server, serves |
| BCS (Unofficial) | Crypto Intel BCS API | risk, labels, fund flow, behaviour. **Unofficial; not affiliated with BlockChain Security.** Built from public API documentation. |
| OFAC SDN List | none (downloads the published CSV, cached for 6 h) | sanctions |
| EVM RPC | Crypto Intel EVM RPC (URL kept secret) | ERC-20 fund flow from logs |
| Esplora | none (URL parameter) | Bitcoin fund flow, behaviour |
| TronGrid | none (URL parameter) | TRON fund flow, behaviour |

## Credentials

- **Crypto Intel Gateway API**: base URL and API key, sent as `x-api-key`. Tested with `GET /v1/usage`.
- **Crypto Intel BCS API (Unofficial)**: API key and base URL. The test performs one label lookup for the zero address, which may use one credit with your provider.
- **Crypto Intel EVM RPC**: the RPC URL (stored as a secret, because hosted RPC URLs usually embed a key) and the chain it serves. Tested with `eth_chainId`.

## Development

```bash
pnpm --filter n8n-nodes-crypto-intel test   # build + tests (tests live in ../../tests/n8n-nodes-crypto-intel)
pnpm --filter n8n-nodes-crypto-intel lint   # n8n-node lint, strict mode
node tools/vendor-wasm-host.ts              # refresh the vendored SDK (from the repo root)
```

## License

MIT
