**English** | [繁體中文](README.zh-TW.md)

# ChainEvidence Guard

Open-source security and verifiable evidence infrastructure for AI agents and digital asset operations.

ChainEvidence Guard is a monorepo of **22 independently shippable products** that also compose into one integrated
stack. Each product has its own package (Rust crate, Go module, npm package, MCP server, n8n node or agent), its own README
and its own tests, and **every product has a command line**. The integrated `ceg` CLI wraps all of them. Shared logic is
written once in Rust and compiled to WebAssembly for TypeScript and Go, so nothing is implemented twice.

> **Disclaimer:** provider integrations for third-party intelligence APIs (including the `bcs` provider) are unofficial
> and not affiliated with or endorsed by the respective vendors. Example data in this repository (addresses, advisories,
> policies) is illustrative.

- [Install](#install) · [Quick start](#quick-start) · [Products](#products) · [CLI reference](#cli-reference) ·
  [Self-hosting](#self-hosting) · [Development](#development) · [Documentation](#documentation)

## Install

| You want | Command |
|---|---|
| **`ceg`, all 22 products** (from source; Go ≥ 1.25, `GOTOOLCHAIN=auto` fetches the pinned toolchain) | `git clone https://github.com/Jest-Test-Team/web3.0-sec && cd web3.0-sec && go build -o bin/ceg ./go/ceg && export PATH=$PWD/bin:$PATH` |
| `ceg` released v0.1.1 | `go install github.com/Jest-Test-Team/web3.0-sec/go/ceg@v0.1.1`: `intel`, `collect`, `evidence`, `eval`, `chaos`, `sign`, `pay`, `intent`, `siem`, `travelrule`. The other modules ship in the next release; until then, build from source. |
| A single product's CLI | `go install github.com/Jest-Test-Team/web3.0-sec/<module>/cmd/<name>@latest` (module paths are in [Products](#products)) |
| npm packages | `npm i -g @jef-ai/crypto-intel-sdk` (`crypto-intel`), `@jef-ai/ceg-evidence`, `@jef-ai/ceg-intent`, `@jef-ai/ceg-signing`; MCP servers run with `npx -y @jef-ai/crypto-intel-mcp` and `npx -y @jef-ai/crypto-investigation-mcp` |
| Rust CLIs | `cargo install ceg-evidence-verifier` (`ceg-evidence`), `ceg-intent`, `ceg-policy`, `ceg-signing` (`ceg-sign`); from a checkout: `cargo install --path crates/forensic-parsers` (`ceg-parse`), `crates/supply-chain-scanner` (`ceg-supply-chain`), `crates/attestation-verifier` (`ceg-attest`) |
| Docker | `docker build -f infro/docker/ceg.Dockerfile -t ceg . && docker run --rm ceg modules` |
| The whole platform as services | [`infro/`](infro/README.md): Docker Compose, Helm, Kubernetes manifests, Terraform (any cluster, or AWS EKS) |

## Quick start

Five minutes, offline, no API keys (the intelligence provider defaults to a deterministic mock dataset):

```sh
git clone https://github.com/Jest-Test-Team/web3.0-sec && cd web3.0-sec
go build -o bin/ceg ./go/ceg && export PATH=$PWD/bin:$PATH
ceg modules                                     # the 22 products and the command for each
ceg intel risk ethereum 0xd3dfe119538e4c935d507c6d9bb6a336af25f874         # E1: risk score, labels, sanctions
ceg intent verify go/intent/examples/permit-phishing-request.json          # H2: REJECTED, exit 3
ceg travelrule decide go/travelrule/examples/transfer-sanctioned.json      # H8: REJECT, exit 4
ceg supplychain scan -format text crates/supply-chain-scanner/examples/risky-project   # H7: 13 findings, exit 3
ceg evidence keygen -o analyst.json
ceg timeline build -i go/timeline/examples/collector-events.jsonl -i go/timeline/examples/siem-alerts.jsonl \
    -html timeline.html -seal case.bundle.json -key analyst.json      # N9 timeline sealed into an N1 bundle
ceg evidence verify case.bundle.json -trust-key analyst.pub.json            # N1: PASS, exit 0
```

Run the platform's services behind one TLS gateway:

```sh
make infro-up            # = infro/compose/scripts/init.sh + docker compose up (https://localhost:8443)
make infro-smoke         # 17 end-to-end checks
make infro-down
```

## Products

| ID | Product | CLI | Code |
|---|---|---|---|
| E1 | crypto-intel-sdk | `ceg intel` · `crypto-intel` (npm) | `packages/sdk-typescript`, `go/intel-sdk` |
| E2 | crypto-intel-mcp | `ceg mcp intel` · `npx -y @jef-ai/crypto-intel-mcp` | `packages/mcp-server` |
| E3 | n8n-nodes-crypto-intel | `ceg n8n install` / `ceg n8n workflow` | `packages/n8n-nodes-crypto-intel` |
| E4 | crypto-intel-collector | `ceg collect` · `intel-collector` | `go/intel-collector` |
| N1 | Verifiable Evidence Engine | `ceg evidence` · `ceg-evidence` (Rust) · `ceg-evidence-js` | `crates/evidence-core`, `crates/evidence-verifier`, `go/evidence`, `packages/evidence` |
| N2 | Crypto Investigation AI Eval | `ceg eval` · `crypto-invest-eval` | `crates/invest-eval-core`, `go/invest-eval`, `packages/invest-eval`, `packages/n8n-nodes-crypto-invest-eval`, `benchmark/ai-investigation` |
| N3 | Custody Chaos Engineering | `ceg chaos` · `custody-chaos` | `go/custody-chaos`, `benchmark/custody-resilience` |
| N4 | Temporal Intelligence Engine | `ceg temporal` · `temporal-intel` | `services/temporal-intel` |
| N5 | Travel Rule Conformance Fuzzer | `ceg trfuzz` · `travelrule-fuzzer` | `go/travelrule-fuzzer` |
| N6 | PQC Evidence Signing | `ceg sign` · `ceg-sign` (Rust) · `ceg-sign-js` | `crates/crypto-signing`, `go/signing`, `packages/signing` |
| N7 | Forensic Parser Security | `ceg parse` · `ceg-parse` (Rust) | `crates/forensic-parsers`, `go/forensic` |
| N8 | Wallet Runtime Attestation | `ceg attest` · `runtime-attestation` · `ceg-attest` (Rust) | `agents/runtime-attestation`, `crates/attestation-verifier` |
| N9 | Forensic Timeline Correlator | `ceg timeline` · `timeline` | `go/timeline` |
| N10 | On-chain Risk Differential Testing | `ceg riskdiff` · `risk-diff` | `go/risk-diff` |
| H1 | Agent Payment Firewall | `ceg pay` · `payment-gateway` · `ceg-payment-firewall-mcp` | `services/payment-gateway`, `packages/payment-firewall`, `crates/payment-client` |
| H2 | Transaction Intent Verifier | `ceg intent` · `intent-verifier` · `ceg-intent` (Rust) | `crates/intent-verifier`, `go/intent`, `packages/intent` |
| H3 | On-chain SIEM Connector | `ceg siem` · `siem-connector` | `agents/siem-connector`, `integrations/ocsf` |
| H4 | Stablecoin Risk Engine | `ceg stablecoin` · `stablecoin-risk` | `services/stablecoin-risk` |
| H5 | Blockchain Investigation MCP | `ceg mcp investigation` · `npx -y @jef-ai/crypto-investigation-mcp` | `packages/investigation-mcp` |
| H6 | Cross-chain Risk Monitor | `ceg crosschain` · `crosschain-monitor` | `agents/crosschain-monitor` |
| H7 | Smart Contract Supply Chain Scanner | `ceg supplychain` · `ceg-supply-chain` (Rust) | `crates/supply-chain-scanner`, `go/supplychain` |
| H8 | Travel Rule Policy Engine | `ceg travelrule` · `travelrule` · `ceg-policy` (Rust) | `crates/policy-engine`, `go/travelrule` |
| ★ | ChainEvidence Guard integrated stack | `ceg` | `go/ceg` (CLI), `infro/` (gateway and deployment) |

## CLI reference

Every product's commands, with a worked example. All commands below were run against this repository from its root
with `ceg` on the `PATH`. `tools/check-readme-cli.sh` re-runs every block marked `cli-check` and compares exit codes.
Every subcommand also has `ceg <module> help`. The standalone binaries in the table above accept the same commands
(for example, `ceg temporal query …` is the same as `temporal-intel query …`).

**Exit codes (all products):** `0` ok / approved / trusted · `1` error, invalid input or failed verification · `2` usage
error (H2 also: needs review) · `3` findings at or above `-fail-on`, rejected or untrusted · `4` H8 reject / H1 step-up required.

### ★ ceg

```sh
ceg modules          # every product, whether it is available, and its command
ceg version
ceg <module> help    # usage of one module
```

### E1 crypto-intel-sdk: `ceg intel`

Normalised risk, labels, sanctions, behaviour and fund flow from pluggable providers. Providers are chosen with
`CEG_INTEL_PROVIDERS=mock,ofac,bcs,evm,esplora,trongrid,ceghttp` (default `mock`); see [`go/intel-sdk`](go/intel-sdk/README.md).

<!-- cli-check:begin -->
```sh
ceg intel risk ethereum 0xd3dfe119538e4c935d507c6d9bb6a336af25f874
ceg intel labels ethereum 0xd3dfe119538e4c935d507c6d9bb6a336af25f874
ceg intel sanctions ethereum 0x8589427373d6d84e98730d7795d8f6f8731fda16
ceg intel fund-flow ethereum 0xd3dfe119538e4c935d507c6d9bb6a336af25f874
ceg intel behavior ethereum 0xd3dfe119538e4c935d507c6d9bb6a336af25f874
```
<!-- cli-check:end -->

```sh
ceg intel serve -addr 127.0.0.1:8080 -api-key "$KEY"     # the Intelligence API over the configured providers
crypto-intel risk ethereum 0xd3df…f874                    # the same from npm (@jef-ai/crypto-intel-sdk)
```

### E2 crypto-intel-mcp: `ceg mcp intel`

An MCP server exposing E1 to AI agents (read-only tools, a policy file, an audit log, hashed bearer tokens over HTTP). It needs Node.js 20 or later.

```sh
ceg mcp intel --help
claude mcp add crypto-intel -- npx -y @jef-ai/crypto-intel-mcp --audit -          # stdio, for Claude Code
ceg mcp intel hash-token "$TOKEN"                                                    # SHA-256 for tokens.json
ceg mcp intel --http 8787 --tokens tokens.json --policy policy.json --audit audit.jsonl   # Streamable HTTP
```

### E3 n8n-nodes-crypto-intel: `ceg n8n`

<!-- cli-check:begin -->
```sh
ceg n8n workflow -o screen.workflow.json     # example address-screening workflow
```
<!-- cli-check:end -->

```sh
ceg n8n install                              # build the node from this checkout into ~/.n8n/nodes (needs pnpm, npm)
n8n import:workflow --input=screen.workflow.json                 # then restart n8n
```

### E4 crypto-intel-collector: `ceg collect`

Polls intelligence providers and chains, and emits normalised `ceg.event/1` JSON lines (files, webhooks, stdout).

<!-- cli-check:begin -->
```sh
ceg collect -kinds                                                     # event kinds
ceg collect -config go/intel-collector/examples/mock-only.json -once   # one cycle, events on stdout
```
<!-- cli-check:end -->

### N1 Verifiable Evidence Engine: `ceg evidence`

Content-addressed evidence bundles with signatures, chain of custody, on-chain anchors, RFC 3161 timestamps and CASE/UCO
export.

<!-- cli-check:begin -->
```sh
ceg evidence keygen -o analyst.json                       # analyst.json (0600) + analyst.pub.json
ceg timeline build -i go/timeline/examples/collector-events.jsonl -seal case.bundle.json -key analyst.json -case-id CASE-1 -o timeline.json
ceg evidence verify case.bundle.json -trust-key analyst.pub.json          # PASS, exit 0
ceg evidence custody case.bundle.json -action transferred -actor alice -key analyst.json
ceg evidence digest case.bundle.json
ceg evidence export-case case.bundle.json > case.jsonld
sed 's/"CASE-1"/"CASE-2"/' case.bundle.json > tampered.json
ceg evidence verify tampered.json -trust-key analyst.pub.json             # FAIL digest, exit 1
```
<!-- cli-check:end -->

With a chain (for example `make infra-up` for local anvil):

```sh
ceg evidence collect -rpc http://127.0.0.1:8545 -tx 0x… -case-id C1 -title Demo -key analyst.json -o bundle.json -with-intel
ceg evidence verify bundle.json -anchor-rpc http://127.0.0.1:8545 -trust-key analyst.pub.json -strict
```

### N2 Crypto Investigation AI Eval: `ceg eval`

A benchmark of 130 deterministic investigation cases (tool-using world, scoring, HTML report, sealed results).

<!-- cli-check:begin -->
```sh
ceg eval generate -o dataset.json                       # 30 scenarios, 130 cases
ceg eval run -agent baseline -o base.jsonl              # baseline agent (oracle, http, chat and anthropic also exist)
ceg eval score -o report.json -html report.html base.jsonl
ceg eval score -min-score 0.9 base.jsonl                # exit 1 below the threshold
```
<!-- cli-check:end -->

`ceg eval run -agent anthropic` benchmarks a Claude model (set `ANTHROPIC_API_KEY`); see [`go/invest-eval`](go/invest-eval/README.md).

### N3 Custody Chaos Engineering: `ceg chaos`

<!-- cli-check:begin -->
```sh
ceg chaos run -out chaos-report benchmark/custody-resilience/scenarios   # 27 fault scenarios, 5 invariants; fails on any violation
```
<!-- cli-check:end -->

The full lab with anvil, Toxiproxy and SoftHSM2 runs with `make chaos-lab`.

### N4 Temporal Intelligence Engine: `ceg temporal`

A bitemporal label store (valid time plus recorded time), so a backtest never sees labels nobody knew at the time.

<!-- cli-check:begin -->
```sh
ceg temporal ingest -store labels.db.jsonl -backfill services/temporal-intel/examples/labels.jsonl
ceg temporal query -store labels.db.jsonl -as-of 2026-04-01T00:00:00Z ethereum 0x000000000000000000000000000000000000aaaa
ceg temporal query -store labels.db.jsonl -as-of 2026-04-01T00:00:00Z -known-at 2026-06-01T00:00:00Z ethereum 0x000000000000000000000000000000000000aaaa
ceg temporal history -store labels.db.jsonl ethereum 0x000000000000000000000000000000000000aaaa
```
<!-- cli-check:end -->

The first query returns no `mixer-deposit` label: that label was valid from 2026-03-01 but recorded only on 2026-05-10. The
second query (with hindsight) includes it. `ceg temporal serve -postgres "$DATABASE_URL" -read-key … -write-key …`
serves the HTTP API that H5 uses.

### N5 Travel Rule Conformance Fuzzer: `ceg trfuzz`

<!-- cli-check:begin -->
```sh
ceg trfuzz mutators                                         # the mutation catalogue
ceg trfuzz run -mode validate -cases 300 -seed 1 -o fuzz.json   # embedded H8 engine
ceg trfuzz run -mode decide -cases 200 -seed 1 -out corpus      # findings saved as reproducible inputs
```
<!-- cli-check:end -->

`-target http://host:8080 -token T` fuzzes any service with the H8 HTTP API, and `-diff` compares two implementations.

### N6 PQC Evidence Signing: `ceg sign`

Hybrid post-quantum signatures (ML-DSA-65 + Ed25519) with context binding, thresholds and signed manifests.

<!-- cli-check:begin -->
```sh
ceg sign algorithms
ceg sign keygen -alg ml-dsa-65+ed25519 -out pq.json
ceg sign pubkey pq.json > pq.pub.json
ceg sign sign -key pq.json -context ceg/report -out README.sig.json README.md
ceg sign verify -trust pq.pub.json -context ceg/report -sig README.sig.json README.md     # exit 0
ceg sign verify -trust pq.pub.json -context other -sig README.sig.json README.md         # wrong context, exit 1
```
<!-- cli-check:end -->

### N7 Forensic Parser Security: `ceg parse`

Bounded parsers that never panic, for RLP, EVM transactions (legacy, 2930, 1559, 4844, 7702), ABI calldata and Bitcoin
transactions. Hostile input is rejected with a coded error.

<!-- cli-check:begin -->
```sh
ceg parse evm-tx 0xf86c098504a817c800825208943535353535353535353535353535353535353535880de0b6b3a76400008025a028ef61340bd939bc2195fe537567866003e1a15d3c71ff63e1590620aa636276a067cbe9d8997f761aecb703304b3800ccf555c9f3dc64214b297fb1966a3b6d83
ceg parse abi -sig 'transfer(address,uint256)' 0xa9059cbb000000000000000000000000d3dfe119538e4c935d507c6d9bb6a336af25f87400000000000000000000000000000000000000000000000000000000000003e8
ceg parse rlp 0xb80100                  # non-canonical length, exit 1
```
<!-- cli-check:end -->

### N8 Wallet Runtime Attestation: `ceg attest`

Measures a wallet or signer runtime (binary, config files) into a PCR, quotes it with a TPM (`-tpm /dev/tpmrm0` or a swtpm
`tcp://`) or a software key, and verifies the quote against reference values.

<!-- cli-check:begin -->
```sh
cp -R agents/runtime-attestation/examples attest-demo
ceg attest keygen -key ak.pem
ceg attest quote -manifest attest-demo/manifest.json -key ak.pem -nonce c0ffee -o evidence.json
ceg attest policy -evidence evidence.json -o policy.json             # golden reference values
ceg attest verify -evidence evidence.json -nonce c0ffee -policy policy.json   # trusted, exit 0
echo tampered >> attest-demo/wallet/signer.toml
ceg attest quote -manifest attest-demo/manifest.json -key ak.pem -nonce c0ffee -o evidence.json
ceg attest verify -evidence evidence.json -nonce c0ffee -policy policy.json   # POLICY_MEASUREMENTS, exit 3
```
<!-- cli-check:end -->

`ceg attest serve` runs the remote verifier (`POST /v1/nonce`, `POST /v1/verify`); `ceg attest attest -server URL` is the
agent side.

### N9 Forensic Timeline Correlator: `ceg timeline`

<!-- cli-check:begin -->
```sh
ceg timeline build -i go/timeline/examples/collector-events.jsonl -i go/timeline/examples/siem-alerts.jsonl -i csv:go/timeline/examples/exchange-log.csv@-90s -html timeline.html -csv timeline.csv -o timeline.json
```
<!-- cli-check:end -->

This merges E4 events, H3 alerts and an exchange CSV whose clock runs 90 s fast into one timeline (8 events, 1 incident).

### N10 On-chain Risk Differential Testing: `ceg riskdiff`

<!-- cli-check:begin -->
```sh
ceg riskdiff run -provider mock -provider dataset:go/risk-diff/examples/vendor-b.json=vendor-b -addresses go/risk-diff/examples/addresses.txt -metamorphic -html riskdiff.html -o riskdiff.json   # 1 critical sanctions disagreement, exit 3
```
<!-- cli-check:end -->

### H1 Agent Payment Firewall: `ceg pay`

An x402 / AP2 payment gateway for AI agents, with budgets, allow-lists, idempotency, step-up approval and a signed
decision log.

<!-- cli-check:begin -->
```sh
ceg pay keygen -out pay.key       # secp256k1 payer key (0600); prints its address
ceg pay token                     # bearer token for CEG_PAYMENT_GATEWAY_TOKENS
```
<!-- cli-check:end -->

```sh
ceg pay mock &                                                       # local x402 merchant and facilitator
CEG_PAYMENT_GATEWAY_TOKENS=research-bot:$(ceg pay token) ceg pay serve -config services/payment-gateway/examples/gateway.json
ceg pay fetch -config services/payment-gateway/examples/gateway.json -agent research-bot -url http://127.0.0.1:4021/report
ceg pay verify-log -log decisions.jsonl -trust log-key.pub.json
```

### H2 Transaction Intent Verifier: `ceg intent`

<!-- cli-check:begin -->
```sh
ceg intent verify go/intent/examples/transfer-request.json                 # APPROVED, exit 0
ceg intent verify go/intent/examples/swapped-recipient-request.json        # recipient differs from the intent, exit 3
ceg intent verify go/intent/examples/permit-phishing-request.json          # unlimited Permit instead of Login, exit 3
ceg intent decode -data 0xa9059cbb000000000000000000000000d3dfe119538e4c935d507c6d9bb6a336af25f87400000000000000000000000000000000000000000000000000000000000003e8
```
<!-- cli-check:end -->

`ceg intent approve` / `check` bind a signed approval to the exact payload. `simulate` and `proxy` take `-rpc`.

### H3 On-chain SIEM Connector: `ceg siem`

<!-- cli-check:begin -->
```sh
ceg siem -rules                       # the Web3 detection rules
ceg siem -demo -format ocsf           # scripted incident through the rules, as OCSF (or json, cef)
```
<!-- cli-check:end -->

`ceg collect … | ceg siem -config agents/siem-connector/examples/connector.json` feeds live E4 events to Splunk HEC,
Elastic/OpenSearch, syslog CEF or webhooks. The SOC dashboard is in `infro/` (`--profile soc`).

### H4 Stablecoin Risk Engine: `ceg stablecoin`

<!-- cli-check:begin -->
```sh
ceg stablecoin assess -format text services/stablecoin-risk/examples/healthy.json    # score 0, exit 0
ceg stablecoin assess -format text services/stablecoin-risk/examples/stressed.json   # severe: undercollateralised, depeg; exit 3
ceg stablecoin assess -events services/stablecoin-risk/examples/collector-events.jsonl -fail-on none services/stablecoin-risk/examples/healthy.json
```
<!-- cli-check:end -->

`ceg stablecoin serve -addr 127.0.0.1:8096 -api-key K` serves `POST /v1/assess`.

### H5 Blockchain Investigation MCP: `ceg mcp investigation`

Case management, tracing, clustering, point-in-time labels (N4) and sealed evidence (N1) over MCP.

```sh
ceg mcp investigation --help
claude mcp add crypto-investigation -- npx -y @jef-ai/crypto-investigation-mcp --cases-dir ./cases --key ./analyst.json
CEG_TEMPORAL_URL=http://127.0.0.1:8095 ceg mcp investigation --cases-dir ./cases --key analyst.json
```

### H6 Cross-chain Risk Monitor: `ceg crosschain`

<!-- cli-check:begin -->
```sh
ceg crosschain sources -config agents/crosschain-monitor/examples/config.json
ceg crosschain check -config agents/crosschain-monitor/examples/config.json agents/crosschain-monitor/examples/bridge-events.jsonl   # unbacked mint, replay, stuck transfer; exit 3
```
<!-- cli-check:end -->

`ceg crosschain watch -config c.json -webhook URL` polls `eth_getLogs` on every configured chain and streams alerts.

### H7 Smart Contract Supply Chain Scanner: `ceg supplychain`

<!-- cli-check:begin -->
```sh
ceg supplychain scan -format text crates/supply-chain-scanner/examples/risky-project      # typosquat, http, floating refs…; exit 3
ceg supplychain scan crates/supply-chain-scanner/examples/clean-project                    # 0 findings, exit 0
ceg supplychain scan -advisories crates/supply-chain-scanner/examples/osv-advisories.json -format sarif -o scan.sarif -fail-on none crates/supply-chain-scanner/examples/risky-project
```
<!-- cli-check:end -->

Upload `scan.sarif` to GitHub code scanning. Point `-advisories` at an OSV export to match known vulnerabilities offline.

### H8 Travel Rule Policy Engine: `ceg travelrule`

<!-- cli-check:begin -->
```sh
ceg travelrule decide go/travelrule/examples/transfer-eu-hosted.json             # ALLOW, exit 0
ceg travelrule decide go/travelrule/examples/transfer-unhosted-unverified.json   # HOLD until the wallet is verified, exit 3
ceg travelrule decide go/travelrule/examples/transfer-sanctioned.json            # REJECT, exit 4
ceg travelrule validate go/travelrule/examples/ivms101-complete.json             # valid IVMS101, exit 0
ceg travelrule validate go/travelrule/examples/ivms101-broken.json               # 7 errors, exit 1
ceg travelrule baseline > policy.json
ceg travelrule lint policy.json
```
<!-- cli-check:end -->

`ceg travelrule sign` / `verify` handle signed policy bundles, `audit-verify` checks the hash-chained audit log, and `serve`
runs the HTTP decision service.

## Self-hosting

[`infro/`](infro/README.md) deploys the platform: E1 API, E2 and H5 MCP over HTTP, N4, H4, H8, H1 and N8, with the SOC pipeline
(E4 → H3 → OpenSearch → Grafana), H6, and N10/N3 as CronJobs. Everything sits behind one Caddy gateway. It includes Docker Compose
(`make infro-up`), a Helm chart, plain Kubernetes manifests, and Terraform for any cluster or for AWS (VPC, EKS, RDS,
ECR, KMS).

## Development

```sh
make test            # Rust + Go + TypeScript
make wasm            # rebuild the shared WASM modules (reproducible Docker build)
make codegen-check   # generated schemas and types are up to date
make infra-up && make it    # integration tests (anvil, Postgres, swtpm, …)
make infro-check     # lint and validate Helm, manifests, Compose and Terraform
tools/check-readme-cli.sh   # run every cli-check block in README.md and README.zh-TW.md
tools/check-docs.sh         # every doc has a zh-TW translation; relative links resolve
```

Toolchains: Rust 1.100 (edition 2024), Go (workspace `go.work`), Node.js 20+ with pnpm, Docker.

## Documentation

- [Architecture](docs/architecture.md) · [Progress](docs/progress.md) · [Security policy](SECURITY.md)
- [Self-hosting](infro/README.md) · [Package release](docs/distribution/package-release.md) · [Defensive CI](docs/defensive-ci.md) ·
  [Non-functional CI](docs/nonfunctional-ci.md) · [Security tests](security-test/README.md)
- Each product's README (paths in [Products](#products)). Every document has a Traditional Chinese version next to it
  (`*.zh-TW.md`).

## License

Apache-2.0
