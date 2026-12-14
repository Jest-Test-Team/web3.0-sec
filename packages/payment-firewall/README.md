**English** | [繁體中文](README.zh-TW.md)

# ceg-payment-firewall

A client and MCP payment proxy for the [Agent Payment Firewall](../../services/payment-gateway). It
lets an AI agent pay for [x402](https://github.com/x402-foundation/x402) resources without holding a
wallet key. Every payment goes through the gateway, which enforces budgets, payee and host
allowlists, KYT, prompt-injection screening, intent checks, AP2 mandates and passkey step-up. The
agent never sees a key or a signed payment.

Zero runtime dependencies, no install scripts, Node 20 or later.

## Quickstart (10 minutes)

```sh
# 1. Run the gateway and a mock x402 merchant (see services/payment-gateway/README.md)
payment-gateway mock &
export CEG_PAYMENT_GATEWAY_TOKENS="research-bot:$(payment-gateway token)"
payment-gateway serve -config gateway.json &

# 2. Give the agent the token
export CEG_PAYMENT_GATEWAY_TOKEN="${CEG_PAYMENT_GATEWAY_TOKENS#research-bot:}"
```

### MCP (Claude Desktop, Claude Code, any MCP client)

```sh
claude mcp add payments -e CEG_PAYMENT_GATEWAY_TOKEN=$CEG_PAYMENT_GATEWAY_TOKEN -- npx -y ceg-payment-firewall-mcp
```

or see [`examples/claude-desktop.json`](examples/claude-desktop.json).

| Tool | What it does |
|---|---|
| `paid_fetch` | Fetch a URL; if it answers 402, the gateway decides and pays. Requires a `purpose`; takes `expected_recipient` and `max_amount` as the declared intent |
| `payment_quote` | Dry-run the firewall on a `PAYMENT-REQUIRED` header without paying |
| `payment_budget` | Budget used and limits per asset in the current window |
| `payment_status` | A payment by id, or a passkey step-up by id |

A `step_up_required` result includes an `approve_url`. The user opens it and approves with their
passkey, and the agent retries with `step_up_id`. `--mandate mandate.txt` attaches an AP2 mandate to
every payment, and `--audit audit.jsonl` records each tool call.

### Library

```ts
import { GatewayClient } from "ceg-payment-firewall";

const gw = new GatewayClient({ url: "http://127.0.0.1:8402", token: process.env.CEG_PAYMENT_GATEWAY_TOKEN });

// Proxy mode: the gateway makes the request and pays.
const r = await gw.fetch("http://127.0.0.1:4021/weather", { purpose: "forecast", intent: { max_amount: "50000" } });
console.log(r.status, r.paid, r.decision?.outcome, r.text());

// Sidecar mode: a fetch() that pays 402s through the gateway, then retries and settles.
const paidFetch = gw.wrapFetch(fetch, { purpose: "forecast" });
await paidFetch("http://127.0.0.1:4021/weather");
```

`transactionId()` computes the AP2 `transaction_id` for a closed Payment Mandate under the gateway's
`ceg-x402-binding-v1` profile, and `decodeHeader()` decodes x402 header values.

## Security notes

* The client accepts only `https` gateways, except on loopback. It does not follow redirects.
* Tool results contain the decision (outcome, reasons, amount, payee) but never the signed payment.
* Denials are final. The server instructions tell the model to report them, not to work around them.
  The real enforcement is in the gateway, so a prompt-injected agent can only spend within policy.
