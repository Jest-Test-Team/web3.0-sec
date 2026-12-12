# ChainEvidence Guard

Open-source security and verifiable evidence infrastructure for AI agents and digital asset operations.

ChainEvidence Guard is a monorepo of **22 independently shippable products** that also compose into one
integrated stack. Each product has its own package (Rust crate, Go module, npm package, CLI, MCP server,
n8n node or agent), its own README and its own tests. Shared logic lives once in Rust and is exposed to
TypeScript and Go through a single WebAssembly module, so nothing is implemented twice.

> **Disclaimer:** provider integrations for third-party intelligence APIs (including the `bcs` provider)
> are unofficial and not affiliated with or endorsed by the respective vendors.

## Products

| ID | Product | Path |
|---|---|---|
| E1 | crypto-intel-sdk ✅ | `packages/sdk-typescript`, `go/intel-sdk` |
| E2 | crypto-intel-mcp ✅ | `packages/mcp-server` |
| E3 | n8n-nodes-crypto-intel ✅ | `packages/n8n-nodes-crypto-intel` |
| E4 | crypto-intel-collector ✅ | `go/intel-collector` |
| N1 | Verifiable Evidence Engine ✅ | `crates/evidence-core`, `crates/evidence-verifier`, `go/evidence`, `packages/evidence` |
| N2 | Crypto Investigation AI Eval ✅ | `crates/invest-eval-core`, `packages/invest-eval`, `packages/n8n-nodes-crypto-invest-eval`, `go/invest-eval`, `benchmark/ai-investigation` |
| H1 | Agent Payment Firewall ✅ | `services/payment-gateway`, `packages/payment-firewall`, `crates/payment-client` |
| H2 | Transaction Intent Verifier ✅ | `crates/intent-verifier`, `go/intent`, `packages/intent` |
| H3 | On-chain SIEM Connector ✅ | `agents/siem-connector` |
| H4 | Stablecoin Risk Engine | `services/stablecoin-risk` |
| H5 | Blockchain Investigation MCP ✅ | `packages/investigation-mcp` |
| H6 | Cross-chain Risk Monitor | `agents/crosschain-monitor` |
| H7 | Smart Contract Supply Chain Scanner | `crates/supply-chain-scanner` |
| H8 | Travel Rule Policy Engine ✅ | `crates/policy-engine`, `go/travelrule` |
| N3 | Custody Chaos Engineering ✅ | `go/custody-chaos`, `benchmark/custody-resilience` |
| N4 | Temporal Intelligence Engine | `services/temporal-intel` |
| N5 | Travel Rule Conformance Fuzzer | `go/travelrule-fuzzer` |
| N6 | PQC Evidence Signing ✅ | `crates/crypto-signing`, `go/signing`, `packages/signing` |
| N7 | Forensic Parser Security | `crates/forensic-parsers` |
| N8 | Wallet Runtime Attestation | `agents/runtime-attestation`, `crates/attestation-verifier` |
| N9 | Forensic Timeline Correlator | `go/timeline` |
| N10 | On-chain Risk Differential Testing | `go/risk-diff` |
| ★ | ChainEvidence Guard integrated stack (`ceg` CLI ✅) | `go/ceg`, `services/intelligence-gateway`, `examples/e2e` |

## Quickstart

```bash
make infra-up                                   # anvil, postgres, mock intel API, …
go run ./go/ceg intel risk ethereum 0x…         # mock provider, no API key
go run ./go/ceg evidence keygen -o analyst.json
go run ./go/ceg evidence collect -rpc http://127.0.0.1:8545 -tx 0x… -case-id C1 -title Demo -key analyst.json -o bundle.json
go run ./go/ceg evidence verify bundle.json -anchor-rpc http://127.0.0.1:8545 -trust-key analyst.pub.json -require-anchor
go run ./go/ceg eval run -agent baseline -o base.jsonl     # N2: benchmark an agent (v1, 130 cases)
go run ./go/ceg eval score -html report.html -evidence report.bundle.json -key analyst.json base.jsonl base.jsonl
go run ./go/ceg collect -config go/intel-collector/examples/mock-only.json -once   # E4 event stream
go run ./go/ceg siem -demo -format cef                     # H3: ten Web3 detection rules, SIEM formats
docker compose -f deploy/compose/soc-demo.yml up -d --build   # H3 SOC dashboard (Grafana + OpenSearch)
go run ./go/ceg intent verify go/intent/examples/permit-phishing-request.json   # H2: exit 3, PERMIT_SIGNATURE
go run ./go/ceg travelrule decide go/travelrule/examples/transfer-sanctioned.json   # H8: exit 4, REJECT
go run ./go/ceg sign keygen -alg ml-dsa-65+ed25519 -out pq.json   # N6: post-quantum hybrid key
go run ./go/ceg pay mock & go run ./go/ceg pay help                # H1: agent payment firewall (x402 / AP2)
go run ./go/ceg chaos run -out chaos-report benchmark/custody-resilience/scenarios   # N3: 27 fault scenarios, 5 invariants
npx crypto-investigation-mcp --cases-dir ./cases --key analyst.json   # H5 over E2 + N1 (MCP, stdio)
make test                                       # Rust + Go + TS
```

See [`docs/architecture.md`](docs/architecture.md) and [`docs/progress.md`](docs/progress.md).

## License
Apache-2.0
