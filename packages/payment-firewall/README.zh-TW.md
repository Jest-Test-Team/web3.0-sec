[English](README.md) | **繁體中文**

# ceg-payment-firewall

[代理支付防火牆](../../services/payment-gateway)的用戶端與 MCP 支付代理。AI 代理不需持有錢包金鑰就能支付
[x402](https://github.com/x402-foundation/x402) 資源。每筆付款都經過閘道，由閘道強制執行預算、收款人與主機允許清單、KYT、
提示注入篩查、意圖檢查、AP2 授權書與 passkey 加強驗證。代理永遠看不到金鑰或已簽署的付款。

零執行期相依、沒有安裝腳本，需要 Node 20 以上。

## 快速開始（10 分鐘）

```sh
# 1. 執行閘道與模擬的 x402 商家（見 services/payment-gateway/README.md）
payment-gateway mock &
export CEG_PAYMENT_GATEWAY_TOKENS="research-bot:$(payment-gateway token)"
payment-gateway serve -config gateway.json &

# 2. 把 token 交給代理
export CEG_PAYMENT_GATEWAY_TOKEN="${CEG_PAYMENT_GATEWAY_TOKENS#research-bot:}"
```

### MCP（Claude Desktop、Claude Code、任何 MCP 用戶端）

```sh
claude mcp add payments -e CEG_PAYMENT_GATEWAY_TOKEN=$CEG_PAYMENT_GATEWAY_TOKEN -- npx -y ceg-payment-firewall-mcp
```

或參考 [`examples/claude-desktop.json`](examples/claude-desktop.json)。

| 工具 | 功能 |
|---|---|
| `paid_fetch` | 取得 URL；若回應 402，由閘道決定並付款。需要 `purpose`；以 `expected_recipient` 與 `max_amount` 作為宣告的意圖 |
| `payment_quote` | 針對 `PAYMENT-REQUIRED` 標頭試跑防火牆，不實際付款 |
| `payment_budget` | 目前時間窗內各資產的已用預算與上限 |
| `payment_status` | 依 ID 查詢付款，或依 ID 查詢 passkey 加強驗證 |

`step_up_required` 結果會帶有 `approve_url`。使用者開啟後以 passkey 核准，代理再以 `step_up_id` 重試。`--mandate mandate.txt`
會為每筆付款附上 AP2 授權書，`--audit audit.jsonl` 會記錄每次工具呼叫。

### 函式庫

```ts
import { GatewayClient } from "ceg-payment-firewall";

const gw = new GatewayClient({ url: "http://127.0.0.1:8402", token: process.env.CEG_PAYMENT_GATEWAY_TOKEN });

// 代理模式：由閘道發出請求並付款。
const r = await gw.fetch("http://127.0.0.1:4021/weather", { purpose: "forecast", intent: { max_amount: "50000" } });
console.log(r.status, r.paid, r.decision?.outcome, r.text());

// Sidecar 模式：一個透過閘道支付 402、再重試並結算的 fetch()。
const paidFetch = gw.wrapFetch(fetch, { purpose: "forecast" });
await paidFetch("http://127.0.0.1:4021/weather");
```

`transactionId()` 依閘道的 `ceg-x402-binding-v1` 設定檔，為已封閉的 Payment Mandate 計算 AP2 `transaction_id`；`decodeHeader()`
解碼 x402 標頭值。

## 安全注意事項

* 用戶端只接受 `https` 閘道（loopback 除外），且不跟隨重新導向。
* 工具結果包含決策（結果、原因、金額、收款人），但絕不包含已簽署的付款。
* 拒絕是最終決定。伺服器指示會要求模型回報拒絕，而不是設法繞過。真正的強制執行在閘道中，因此遭提示注入的代理也只能在政策範圍內花費。
