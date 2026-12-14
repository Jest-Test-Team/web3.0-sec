**English** | [繁體中文](README.zh-TW.md)

# ceg: the ChainEvidence Guard CLI

`ceg` is one binary for the integrated stack. It covers all 22 products. Every product also ships standalone, as a crate, an npm
package or a Go module with its own CLI. `ceg` wires them together, so an investigation runs from intelligence lookups to
signed, verifiable evidence.

```bash
# from a checkout (all modules; the new ones are tagged in the next release)
go build -o bin/ceg ./go/ceg
# released v0.1.1: intel, collect, evidence, eval, chaos, sign, pay, intent, siem, travelrule
go install github.com/Jest-Test-Team/web3.0-sec/go/ceg@v0.1.1
ceg modules
```

| Module | Product | Commands |
|---|---|---|
| `ceg intel` | E1 crypto-intel-sdk | `risk`, `labels`, `sanctions`, `fund-flow`, `behavior` `<chain> <address>`; `serve` |
| `ceg mcp intel` | E2 crypto-intel-mcp | runs `npx -y @jef-ai/crypto-intel-mcp` with your arguments |
| `ceg n8n` | E3 n8n-nodes-crypto-intel | `install`, `workflow` |
| `ceg collect` | E4 crypto-intel-collector | `-config c.json [-once] [-kinds]` |
| `ceg evidence` | N1 Verifiable Evidence Engine | `collect`, `verify`, `sign`, `custody`, `digest`, `export-case`, `keygen` |
| `ceg eval` | N2 Crypto Investigation AI Eval | `generate`, `tools`, `run`, `score`, `html` |
| `ceg chaos` | N3 Custody Chaos Engineering | `run`, `check`, … |
| `ceg temporal` | N4 Temporal Intelligence Engine | `ingest`, `query`, `history`, `snapshot`, `serve` |
| `ceg trfuzz` | N5 Travel Rule Conformance Fuzzer | `run`, `mutators`, `replay` |
| `ceg sign` | N6 PQC Evidence Signing | `keygen`, `pubkey`, `sign`, `verify`, `manifest-sign`, `manifest-verify`, `algorithms` |
| `ceg parse` | N7 Forensic Parser Security | `rlp`, `evm-tx`, `btc-tx`, `abi` |
| `ceg attest` | N8 Wallet Runtime Attestation | `keygen`, `measure`, `quote`, `policy`, `verify`, `serve`, `attest` |
| `ceg timeline` | N9 Forensic Timeline Correlator | `build` |
| `ceg riskdiff` | N10 On-chain Risk Differential Testing | `run` |
| `ceg pay` | H1 Agent Payment Firewall | `serve`, `fetch`, `evaluate`, `keygen`, `token`, `mock`, `verify-log`, `decode`, `ap2-*` |
| `ceg intent` | H2 Transaction Intent Verifier | `verify`, `approve`, `check`, `decode`, `simulate`, `proxy`, `render`, `lint`, `scaffold`, `hash-typed` |
| `ceg siem` | H3 On-chain SIEM Connector | `-config`, `-demo`, `-replay`, `-rules` |
| `ceg stablecoin` | H4 Stablecoin Risk Engine | `assess`, `serve` |
| `ceg mcp investigation` | H5 Blockchain Investigation MCP | runs `npx -y @jef-ai/crypto-investigation-mcp` with your arguments |
| `ceg crosschain` | H6 Cross-chain Risk Monitor | `check`, `watch`, `sources` |
| `ceg supplychain` | H7 Smart Contract Supply Chain Scanner | `scan` |
| `ceg travelrule` | H8 Travel Rule Policy Engine | `decide`, `validate`, `lint`, `diff`, `sign`, `verify`, `baseline`, `redact`, `audit-verify`, `serve` |

The [root README](../../README.md#cli-reference) has a worked example for each module, and every example there is
checked by `tools/check-readme-cli.sh`.

**Exit codes:** `0` ok, `1` error or failed verification, `2` usage, `3` findings / rejected / untrusted, `4` H8 reject or
H1 step-up required.

## Investigation quick start (no API keys)

```bash
make infra-up                                     # anvil + mock intel API
ceg intel risk ethereum 0x…                       # mock provider by default (CEG_INTEL_PROVIDERS)
ceg evidence keygen -o analyst.json               # analyst.json (0600) + analyst.pub.json
ceg evidence collect -rpc http://127.0.0.1:8545 -tx 0x… -account 0x… -with-intel \
    -case-id CASE-1 -title "Drain" -key analyst.json -o bundle.json
ceg evidence verify bundle.json -anchor-rpc http://127.0.0.1:8545 -trust-key analyst.pub.json -require-anchor
ceg evidence export-case bundle.json > bundle.case.jsonld
```

`-with-intel` adds a crypto-intel-sdk risk result for each account. Each result goes in as an **observed claim** with its
provider provenance. These claims are never presented as provable facts.

Intel providers are configured with the `CEG_INTEL_*` environment variables (see `go/intel-sdk`). The BCS provider is
**unofficial and not affiliated** with BCS.

## Benchmark an AI investigation agent (N2)

```bash
ceg eval run -agent baseline -o base.jsonl                     # or: anthropic | chat | http | oracle
ceg eval run -agent anthropic -model claude-opus-5-5 -limit 10 -o claude.jsonl   # ant auth login, or ANTHROPIC_API_KEY
ceg eval score -agent baseline -html report.html -min-score 0.8 \
    -evidence report.bundle.json -key analyst.json base.jsonl base.jsonl
ceg evidence verify report.bundle.json -trust-key analyst.pub.json -require-signature -file report.json=report.json
```

`-evidence` seals the report into a signed N1 bundle, so anyone can verify a published benchmark result offline. Two or more
answer files enable the reproducibility dimension. Methodology: [`benchmark/ai-investigation`](../../benchmark/ai-investigation).
