**English** | [繁體中文](README.zh-TW.md)

# crypto-intel-sdk (Go)

Vendor-neutral crypto intelligence SDK for Go. It puts one interface over many intelligence
sources, with an **API Credit Guard** so that AI agents and automations cannot burn through API
credits.

```go
client := intel.New(providers, intel.WithGuard(intel.NewGuard(intel.GuardConfig{Budget: 1000, DefaultCost: 5})))
risk, err := client.RiskScore(ctx, cegtypes.Address{Chain: "ethereum", Address: "0x..."})
```

## Operations
`RiskScore`, `Labels`, `Sanctions`, `FundFlow`, `Behavior`. Every result carries `SourceProvenance`:
provider, method, request ID, retrieval time, response SHA-256 and credits, so results can go
straight into a verifiable evidence bundle.

## Providers

| Provider | Package | Ops | Needs |
|---|---|---|---|
| Mock (synthetic dataset) | `providers/mock` | all | nothing |
| OFAC SDN list | `providers/ofac` | sanctions | file or download |
| BCS Intelligence API (**unofficial**) | `providers/bcs` | all | `BCS_API_KEY` |
| EVM JSON-RPC (ERC-20 logs) | `providers/evm` | fund flow | RPC URL |
| Esplora (Bitcoin) | `providers/esplora` | fund flow | Esplora URL |
| TronGrid (TRC-20) | `providers/trongrid` | fund flow | optional key |
| Any CEG Intelligence API | `providers/ceghttp` | all | server URL |

> The `bcs` provider is unofficial and not affiliated with or endorsed by BlockChain Security.
> It is written from the vendor's public API documentation.

## API Credit Guard
- **Budget per window:** reservations are atomic, so concurrent agents can never overspend. Failed
  calls are refunded, because providers only bill successful calls.
- **Single-flight:** identical in-flight queries become one upstream call.
- **TTL cache** per (provider, operation, address, query).
- `Usage()` reports spent, reserved, calls, cache hits, de-duplicated calls and rejections.

## 10-minute quickstart
```sh
go run ./examples/quickstart          # offline, no API key
go run ./cmd/intel-mock -addr :8080   # mock REST server; spec at /openapi.yaml (compose: localhost:18090)
curl localhost:8080/v1/addresses/ethereum/<address>/risk
```

Configure from the environment with `setup.FromEnv()`, for example
`CEG_INTEL_PROVIDERS=bcs,ofac BCS_API_KEY=... CEG_INTEL_BUDGET=500`.

## REST API
`server.New` serves the vendor-neutral API in [`server/openapi.yaml`](server/openapi.yaml). It is
used by `intel-mock` and by the ChainEvidence Guard intelligence gateway.
