**English** | [繁體中文](README.zh-TW.md)

# risk-diff (N10: On-chain Risk Differential Testing)

Sends the same addresses to two or more crypto-intel-sdk (E1) providers, normalizes their answers
and reports where they disagree. Optionally it also tests metamorphic properties of each
provider, which must hold whatever the ground truth is.

| Code | Severity | Meaning |
|---|---|---|
| `SANCTIONS_MISMATCH` | critical | one provider says sanctioned, another says not |
| `RISK_LEVEL_MISMATCH` | medium (1 level) / high (2 or more levels) | risk levels differ |
| `SCORE_DIVERGENCE` | low | scores differ by at least `-score-delta` (default 25) |
| `LABEL_DISAGREEMENT` | info | label-set Jaccard similarity is below `-jaccard` (default 0.5) |
| `PROVIDER_ERROR` | low | a provider failed for this address |
| `CASE_SENSITIVE` (`-metamorphic`) | medium; critical if the sanctions answer flips | upper-case hex changed the answer (a screen can be evaded) |
| `NONDETERMINISTIC` (`-metamorphic`) | medium | repeating the query in reverse order changed the answer |

## Install

```bash
go install github.com/Jest-Test-Team/web3.0-sec/go/risk-diff/cmd/risk-diff@latest   # or: ceg riskdiff …
```

## CLI

```bash
# Built-in mock provider vs. a stale "vendor B" snapshot (examples/vendor-b.json)
risk-diff run -provider mock -provider dataset:examples/vendor-b.json \
  -addresses examples/addresses.txt -metamorphic -o report.json -html report.html
# stderr: 8 addresses, 2 providers, 6 findings map[critical:1 high:2 info:1 low:2], agreement 75.0%
# exit 3 (a critical finding)

# Real providers (configured with the usual env vars), ad-hoc addresses
OFAC_SDN_PATH=sdn.csv risk-diff run -provider ofac -provider bcs ethereum 0x8e30…33ca
```

| Flag | Meaning |
|---|---|
| `-provider P` (repeatable) | `mock`, `ofac`, `bcs`, `evm`, `esplora`, `trongrid`, `ceghttp` (env as in E1: `CEG_INTEL_*`, `BCS_API_KEY`, `OFAC_SDN_PATH`, …) or `dataset:FILE[=NAME]` (the mock provider's JSON format) |
| `-addresses FILE` | lines of `<chain> <address>` |
| `-metamorphic` | per-provider property checks (one provider is then enough) |
| `-o`, `-html` | JSON and self-contained HTML reports |
| `-fail-on SEV` | exit 3 when a finding is at least `SEV` (default `critical`; `none` never fails) |

Exit codes: 0 OK, 1 error, 2 usage, 3 findings at or above `-fail-on`. This makes it usable as a
CI or CronJob gate: the self-hosting stack in `infro/` runs it nightly.

## Library

```go
rep, err := riskdiff.Run(ctx, []intel.Provider{a, b}, addrs, riskdiff.Options{Metamorphic: true})
```
