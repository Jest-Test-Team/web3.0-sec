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
| E1 | crypto-intel-sdk | `packages/sdk-typescript`, `go/intel-sdk` |
| E2 | crypto-intel-mcp | `packages/mcp-server` |
| E3 | n8n-nodes-crypto-intel | `packages/n8n-nodes-crypto-intel` |
| E4 | crypto-intel-collector | `go/intel-collector` |
| N1 | Verifiable Evidence Engine | `crates/evidence-core`, `crates/evidence-verifier` |
| N2 | Crypto Investigation AI Eval | `crates/invest-eval-core`, `packages/invest-eval`, `go/invest-eval` |
| H1 | Agent Payment Firewall | `services/payment-gateway` |
| H2 | Transaction Intent Verifier | `crates/intent-verifier` |
| H3 | On-chain SIEM Connector | `agents/siem-connector` |
| H4 | Stablecoin Risk Engine | `services/stablecoin-risk` |
| H5 | Blockchain Investigation MCP | `packages/investigation-mcp` |
| H6 | Cross-chain Risk Monitor | `agents/crosschain-monitor` |
| H7 | Smart Contract Supply Chain Scanner | `crates/supply-chain-scanner` |
| H8 | Travel Rule Policy Engine | `crates/policy-engine`, `go/travelrule` |
| N3 | Custody Chaos Engineering | `go/custody-chaos` |
| N4 | Temporal Intelligence Engine | `services/temporal-intel` |
| N5 | Travel Rule Conformance Fuzzer | `go/travelrule-fuzzer` |
| N6 | PQC Evidence Signing | `crates/crypto-signing` |
| N7 | Forensic Parser Security | `crates/forensic-parsers` |
| N8 | Wallet Runtime Attestation | `agents/runtime-attestation`, `crates/attestation-verifier` |
| N9 | Forensic Timeline Correlator | `go/timeline` |
| N10 | On-chain Risk Differential Testing | `go/risk-diff` |

See [`docs/architecture.md`](docs/architecture.md) and [`docs/progress.md`](docs/progress.md).

## License
Apache-2.0
# web3.0-sec
