# ceg: the ChainEvidence Guard CLI

`ceg` is one binary for the integrated stack. Every product also ships standalone as a crate, npm package or Go module. `ceg` wires them together, so an investigation runs from intelligence lookups to signed, verifiable evidence.

```bash
go install github.com/Jest-Test-Team/web3.0-sec/go/ceg@latest
ceg modules
```

| Module | Product | Commands |
|---|---|---|
| `ceg intel` | E1 crypto-intel-sdk | `risk`, `labels`, `sanctions`, `fund-flow`, `behavior` `<chain> <address>`; `serve` |
| `ceg evidence` | N1 Verifiable Evidence Engine, N6 signing | `collect`, `verify`, `sign`, `custody`, `digest`, `export-case`, `keygen` |

The other modules are added phase by phase. `ceg modules` shows what is available.

## Quickstart (10 minutes, no API keys)

```bash
make infra-up                                     # anvil + mock intel API
ceg intel risk ethereum 0x…                       # mock provider by default (CEG_INTEL_PROVIDERS)
ceg evidence keygen -o analyst.json               # analyst.json (0600) + analyst.pub.json
ceg evidence collect -rpc http://127.0.0.1:8545 -tx 0x… -account 0x… -with-intel \
    -case-id CASE-1 -title "Drain" -key analyst.json -o bundle.json
ceg evidence verify bundle.json -anchor-rpc http://127.0.0.1:8545 -trust-key analyst.pub.json -require-anchor
ceg evidence export-case bundle.json > bundle.case.jsonld
```

`-with-intel` adds a crypto-intel-sdk risk result for each account. Each result goes in as an **observed claim** with its provider provenance. These claims are never presented as provable facts.

Intel providers are configured with the `CEG_INTEL_*` environment variables (see `go/intel-sdk`). The BCS provider is **unofficial and not affiliated** with BCS.

`verify` exits with `0` for valid, `1` for invalid and `2` for a usage error.

## Benchmark an AI investigation agent (N2)

```bash
ceg eval run -agent baseline -o base.jsonl                     # or: anthropic | chat | http | oracle
ceg eval run -agent anthropic -model claude-opus-5-5 -limit 10 -o claude.jsonl   # ant auth login, or ANTHROPIC_API_KEY
ceg eval score -agent baseline -html report.html -min-score 0.8 \
    -evidence report.bundle.json -key analyst.json base.jsonl base.jsonl
ceg evidence verify report.bundle.json -trust-key analyst.pub.json -require-signature -file report.json=report.json
```

`-evidence` seals the report into a signed N1 bundle, so anyone can verify a published benchmark result offline. Two or more answer files enable the reproducibility dimension. Methodology: [`benchmark/ai-investigation`](../../benchmark/ai-investigation).
