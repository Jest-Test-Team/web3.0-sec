**English** | [繁體中文](README.zh-TW.md)

# crypto-intel-sdk

Vendor-neutral crypto intelligence SDK for TypeScript and JavaScript: **address risk, labels,
sanctions screening, fund flow and transaction behaviour** behind one interface. Includes an
**API Credit Guard** so AI agents and automations cannot burn through paid API credits.

- **Zero runtime dependencies.** It uses only `fetch` and WebCrypto, and runs on Node ≥ 20, Deno, Bun and browsers.
- Every result carries provenance: provider, method, request ID, retrieval time, response SHA-256 and credits.
- Same data model and providers as the Go SDK (`github.com/Jest-Test-Team/web3.0-sec/go/intel-sdk`).

```sh
npm install crypto-intel-sdk
```

## 10-minute quickstart (no API key)
```ts
import { IntelClient, MockProvider, CreditGuard } from "crypto-intel-sdk";

const mock = new MockProvider(); // synthetic, fictional dataset
const client = new IntelClient([mock], { guard: new CreditGuard({ budget: 100, defaultCost: 5, cacheTtlMs: 60_000 }) });

const drainer = mock.find("phishing-drainer")!;
const risk = await client.riskScore({ chain: drainer.chain, address: drainer.address });
const flow = await client.fundFlow({ chain: drainer.chain, address: drainer.address }, { depth: 2 });
console.log(risk.level, flow.edges.length, client.guard.usage());
```

Or from the shell: `npx crypto-intel risk ethereum 0x...`

## Providers

| Provider | Class | Operations | Needs |
|---|---|---|---|
| Mock dataset | `MockProvider` | all | nothing |
| OFAC SDN list | `OfacProvider` + `SdnList` | sanctions | SDN.CSV (file or download) |
| BCS Intelligence API (**unofficial**) | `BcsProvider` | all | API key |
| EVM JSON-RPC | `EvmProvider` | fund flow (ERC-20) | RPC URL |
| Esplora (Bitcoin) | `EsploraProvider` | fund flow | Esplora URL |
| TronGrid | `TronGridProvider` | fund flow (TRC-20) | optional key |
| CEG Intelligence API | `CegHttpProvider` | all | server URL (mock server or gateway) |

> `BcsProvider` is unofficial and not affiliated with or endorsed by BlockChain Security. It is
> written from the vendor's public API documentation.

`clientFromEnv()` builds a client from `CEG_INTEL_PROVIDERS`, `BCS_API_KEY`, `CEG_INTEL_BUDGET` and
related variables. These are the same names as in the Go SDK.

## API Credit Guard
- Reserves credits before each upstream call, so concurrent calls can never exceed the budget.
- Refunds failed calls.
- Collapses identical in-flight calls into one.
- Caches results for a TTL.

`guard.usage()` reports spent, reserved, calls, cache hits, de-duplicated calls and rejections.

## License
Apache-2.0
