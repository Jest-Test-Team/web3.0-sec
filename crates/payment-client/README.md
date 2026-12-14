**English** | [繁體中文](README.zh-TW.md)

# ceg-payment-client

A blocking Rust client for the [Agent Payment Firewall](../../services/payment-gateway). It lets AI
agents pay [x402](https://github.com/x402-foundation/x402) resources through a gateway that holds the
wallet key. The gateway enforces budgets, payee and host allowlists, KYT, prompt-injection
screening, intent checks, AP2 mandates and passkey step-up.

```rust
use ceg_payment_client::{FetchRequest, GatewayClient};

let gw = GatewayClient::new("http://127.0.0.1:8402", std::env::var("CEG_PAYMENT_GATEWAY_TOKEN").ok())?;
let r = gw.fetch(&FetchRequest { url: "http://127.0.0.1:4021/weather".into(), purpose: Some("forecast".into()), ..Default::default() })?;
println!("{} paid={} {}", r.status, r.paid, r.text());
```

| Method | Endpoint |
|---|---|
| `fetch` | `POST /v1/fetch`: the gateway makes the request and pays a 402 if allowed |
| `evaluate` | `POST /v1/evaluate`, sidecar mode: returns the decision plus the header to attach (`dry_run` for a quote) |
| `settle` | `POST /v1/settle`: report the paid response, so a failed settlement is refunded |
| `budget`, `payment`, `approve_url` | budget use, payment status, and the passkey approval page |

`transaction_id()` computes the AP2 `transaction_id` for a closed Payment Mandate under the gateway's
`ceg-x402-binding-v1` profile. It matches the Go gateway byte for byte.

The client accepts only `https` gateways, except on loopback, and does not follow redirects.

## Quickstart

Start the gateway and its mock merchant first (see the gateway README), then run:

```sh
CEG_PAYMENT_GATEWAY_TOKEN=... cargo run -p ceg-payment-client --example fetch -- http://127.0.0.1:4021/weather
```
