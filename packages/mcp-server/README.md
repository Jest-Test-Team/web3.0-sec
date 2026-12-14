**English** | [繁體中文](README.zh-TW.md)

# crypto-intel-mcp

A read-only [Model Context Protocol](https://modelcontextprotocol.io) server for blockchain intelligence. AI agents can ask about an address's **risk, labels, sanctions status, fund flow and behaviour** without getting a way to move funds. Every call passes three checks:

- **per-tool authorization**: each tool can be limited to named callers, or disabled;
- **query budgets**: a total per caller and a cap per tool;
- **the provider credit budget**: the SDK's API Credit Guard, with caching and in-flight deduplication.

It is built on [`crypto-intel-sdk`](../sdk-typescript) and is part of [ChainEvidence Guard](../../README.md). The server has no other runtime dependency and the MCP implementation is dependency-free. It uses the **mock provider by default**, so it runs with no API key.

## Quickstart

```bash
npx -y crypto-intel-mcp --help
```

Claude Desktop, Claude Code or any MCP client (see [`examples/claude-desktop.json`](examples/claude-desktop.json)):

```json
{ "mcpServers": { "crypto-intel": { "command": "npx", "args": ["-y", "crypto-intel-mcp", "--audit", "-"],
  "env": { "CEG_INTEL_PROVIDERS": "mock", "CEG_INTEL_BUDGET": "500" } } } }
```

```bash
claude mcp add crypto-intel -- npx -y crypto-intel-mcp
```

Then ask, for example: *"Screen 0x8e301e91e25068d91864f743fe650695b64133ca on ethereum and explain the risk."*

It also runs from this repository's `ceg` CLI: `ceg mcp intel …` starts the published `@jef-ai/crypto-intel-mcp` with your arguments.

## Tools

| Tool | What it returns |
|---|---|
| `intel_risk_score` | level, score 0–100, reasons, provider provenance |
| `intel_labels` | attribution labels (entity, category, source) |
| `intel_sanctions` | sanctions screening (e.g. OFAC SDN) with list provenance |
| `intel_fund_flow` | counterparty flows in and out (`from_ts`, `to_ts`, `depth` ≤ 3, `limit` ≤ 200) |
| `intel_behavior` | first/last seen, counts, volumes, behaviour flags |
| `intel_usage` | the caller's remaining query budget and the credit budget |
| `intel_providers` | configured providers, in fallback order |

Every tool is annotated `readOnlyHint: true` and `destructiveHint: false`. Each result carries a `request_id` that is forwarded upstream as `X-Request-Id`. Tool errors have stable codes: `invalid_address`, `invalid_argument`, `denied_tool`, `denied_chain`, `denied_address`, `denied_query_budget`, `denied_tool_budget`, `budget_exceeded`, `unsupported`, `provider_unavailable`, `provider_error`.

Addresses are checked per chain family (charset and length) **before** any provider is called. Label text from providers is described to the model as data, not instructions.

## Providers and credits

These come from the same environment variables as the SDK:

- `CEG_INTEL_PROVIDERS=mock,ofac,bcs,evm,esplora,trongrid,ceghttp`
- `CEG_INTEL_BUDGET` (credits per window, 0 = unlimited), `CEG_INTEL_WINDOW_MS`, `CEG_INTEL_COST`, `CEG_INTEL_CACHE_TTL_MS`
- `CEG_INTEL_FALLBACK=1`
- `BCS_API_KEY`, `CEG_EVM_RPC_URL`, …

The `bcs` provider is **unofficial and not affiliated** with BlockChain Security. It is built from public API documentation.

## Policy

`--policy policy.json` (see [`examples/policy.json`](examples/policy.json)):

```json
{
  "default": { "allow": true, "principals": ["analyst", "stdio"] },
  "tools": { "intel_fund_flow": { "max_calls": 50 }, "intel_behavior": { "allow": false } },
  "max_queries": 300,
  "chains": ["ethereum", "bitcoin", "tron"],
  "deny_addresses": ["0x…internal treasury…"]
}
```

A tool a caller may not use is also hidden from that caller's `tools/list`. With no policy file, the server allows every tool and limits each caller to 500 queries.

## Remote (Streamable HTTP)

```bash
crypto-intel-mcp hash-token "$ANALYST_TOKEN"          # -> 64 hex chars
echo '{"<sha256>": "analyst"}' > tokens.json
crypto-intel-mcp --http 8787 --tokens tokens.json --policy policy.json --audit audit.jsonl
```

HTTP mode always requires bearer tokens, and only their SHA-256 hashes are stored. Each token maps to a principal, and policy rules apply per principal. The server binds to `127.0.0.1` unless you pass `--host`, rejects cross-origin browser requests unless the origin is listed with `--origin` (DNS-rebinding protection), and caps request bodies at 1 MiB. Put TLS in front of it with a reverse proxy (the `infro/` gateway does this).

## Audit log

`--audit file.jsonl` (written owner-only) or `--audit -` (stderr; stdout stays clean for stdio) writes one line per call:

```json
{"at":"2026-12-12T09:30:00.000Z","principal":"analyst","tool":"intel_sanctions","args":{"chain":"ethereum","address":"0x…"},"outcome":"ok","ms":3}
```

`outcome` is one of `ok`, `denied`, `error` or `unknown_tool`.

## Library use

```ts
import { clientFromEnv } from "crypto-intel-sdk";
import { createIntelMcp } from "crypto-intel-mcp";

const { server } = createIntelMcp({ client: await clientFromEnv(), policy: { max_queries: 100 }, extraTools: [] });
await server.serveStdio();
```

`extraTools` is how [`crypto-investigation-mcp`](../investigation-mcp) adds its workflow tools on top of the same authorization and budgets.

## License

Apache-2.0
