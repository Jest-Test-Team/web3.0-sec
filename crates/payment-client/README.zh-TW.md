[English](README.md) | **繁體中文**

# ceg-payment-client

[代理支付防火牆](../../services/payment-gateway)的阻塞式 Rust 用戶端。AI 代理可透過持有錢包金鑰的閘道，支付
[x402](https://github.com/x402-foundation/x402) 資源。閘道會強制執行預算、收款人與主機允許清單、KYT、提示注入篩查、意圖檢查、
AP2 授權書與 passkey 加強驗證。

```rust
use ceg_payment_client::{FetchRequest, GatewayClient};

let gw = GatewayClient::new("http://127.0.0.1:8402", std::env::var("CEG_PAYMENT_GATEWAY_TOKEN").ok())?;
let r = gw.fetch(&FetchRequest { url: "http://127.0.0.1:4021/weather".into(), purpose: Some("forecast".into()), ..Default::default() })?;
println!("{} paid={} {}", r.status, r.paid, r.text());
```

| 方法 | 端點 |
|---|---|
| `fetch` | `POST /v1/fetch`：由閘道發出請求，若允許則支付 402 |
| `evaluate` | `POST /v1/evaluate`，sidecar 模式：回傳決策與要附加的標頭（`dry_run` 可取得報價） |
| `settle` | `POST /v1/settle`：回報已付款的回應，讓結算失敗時能退款 |
| `budget`、`payment`、`approve_url` | 預算使用量、付款狀態，以及 passkey 核准頁面 |

`transaction_id()` 依閘道的 `ceg-x402-binding-v1` 設定檔，為已封閉的 Payment Mandate 計算 AP2 `transaction_id`，與 Go 閘道逐位元組一致。

用戶端只接受 `https` 閘道（loopback 除外），且不跟隨重新導向。

## 快速開始

先啟動閘道與其模擬商家（見閘道的 README），再執行：

```sh
CEG_PAYMENT_GATEWAY_TOKEN=... cargo run -p ceg-payment-client --example fetch -- http://127.0.0.1:4021/weather
```
