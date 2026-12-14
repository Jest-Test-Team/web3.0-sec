**English** | [繁體中文](README.zh-TW.md)

# crypto-investigation-mcp

An MCP server for **blockchain investigations**. An AI agent can open a case, trace funds, check what was known at a past time, write down its reasoning, and seal everything into a **verifiable evidence bundle** that anyone can check offline.

It is built on three parts of [ChainEvidence Guard](../../README.md):

| Layer | From |
|---|---|
| Read-only intelligence tools, per-tool authorization, query and credit budgets, audit log, stdio and HTTP transports | [`crypto-intel-mcp`](../mcp-server) (E2) |
| Evidence bundles: sealed digest, custody, signatures, offline verifier | [`ceg-evidence`](../evidence) (N1) |
| As-of label history, free of look-ahead bias | Temporal Intelligence (N4), via `CEG_TEMPORAL_URL` |

It uses the mock provider by default, so it runs with no API key. Nothing it does can move funds. The only things it writes are its own case files.

## Quickstart

```bash
ceg evidence keygen -o analyst.json          # or any Ed25519 / P-256 key file from ceg-evidence
claude mcp add crypto-investigation -- npx -y crypto-investigation-mcp --cases-dir ./cases --key ./analyst.json
```

Then follow [`examples/walkthrough.md`](examples/walkthrough.md). For Claude Desktop, see [`examples/claude-desktop.json`](examples/claude-desktop.json).
It also runs from this repository's `ceg` CLI: `ceg mcp investigation …` starts the published
`@jef-ai/crypto-investigation-mcp` with your arguments.

## Tools

| Tool | Kind | What it does |
|---|---|---|
| `intel_risk_score`, `intel_labels`, `intel_sanctions`, `intel_fund_flow`, `intel_behavior` | read | E2 lookups; pass `case_id` to record the result as an observation |
| `trace_funds` | read | Breadth-first tracing (`out` / `in` / `both`). Stops at exchanges, mixers and bridges, at `max_hops` / `max_nodes`, or when credits run out (returns a partial graph with `stopped: "budget_exceeded"`). `as_of` / `from_ts` / `to_ts` limit the time window. Returns nodes, edges, endpoints and the value that reached each endpoint. |
| `labels_as_of` | read | Labels as recorded at a past time (N4). It **never** substitutes today's labels: with no history source it fails with `history_unavailable`. |
| `case_open`, `case_list`, `case_get`, `case_add_note` | case | Cases with append-only notes marked `fact`, `inference` or `hypothesis` |
| `evidence_build` | case | Seals observations into an N1 bundle. Observations become **observed claims** with provider provenance, and notes are attached as a file. Each assertion must cite the observations that support it and is marked fact or inference. The bundle is signed with `--key`. |
| `evidence_verify` | read | Offline verification of a bundle (inline, or a file saved in a case) |
| `intel_usage`, `intel_providers` | read | Budgets and providers |

A provider's label or risk score is recorded as what the provider *said*, with its provenance. It is never presented as a provable fact. Label text is described to the model as data, not instructions.

## Configuration

| Flag / env | Meaning |
|---|---|
| `--cases-dir DIR` | Persist cases (`<id>.case.json`, owner-only) and bundles (`<id>/evidence-<digest>.json`). Without it, cases live in memory and bundles are returned inline. |
| `--key file` | Signing key (secret key file). A public key is refused here. |
| `--trust-key file` | More public keys trusted by `evidence_verify` |
| `--policy file` | Same format as crypto-intel-mcp. For example, restrict `evidence_build` to `["lead"]`. |
| `--audit file\|-` | JSONL audit log of every call |
| `--http PORT --tokens tokens.json` | Streamable HTTP with hashed bearer tokens (see crypto-intel-mcp) |
| `CEG_INTEL_*`, `BCS_API_KEY`, … | Providers and credit budget (crypto-intel-sdk). The BCS provider is unofficial and not affiliated. |
| `CEG_TEMPORAL_URL`, `CEG_TEMPORAL_API_KEY` | Label history: `GET {url}/v1/labels/{chain}/{address}?as_of=RFC3339` |

## Library use

```ts
import { clientFromEnv } from "crypto-intel-sdk";
import { CaseStore, createInvestigationMcp } from "crypto-investigation-mcp";

const { server } = createInvestigationMcp({ client: await clientFromEnv(), cases: new CaseStore({ dir: "./cases" }) });
await server.serveStdio();
```

`traceFunds(client, subject, query)` can also be used on its own.

## Limits

- Tracing follows the flows a provider reports. Its accuracy is bounded by the provider's coverage and by the time window.
- An evidence bundle proves *what was observed, when and from whom*. A provider's label cannot be proven on-chain. Add on-chain inclusion proofs with `ceg evidence collect` when a claim depends on a transaction.

## License

Apache-2.0
